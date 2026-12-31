package store

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/internal/filelayout"
	"github.com/Xiaoxusheng/ternseal/wire"
	bolt "go.etcd.io/bbolt"
)

const fileTestService = "local-tern-demo"

var fileOwner = Identity{Tenant: "files-demo", Principal: "owner"}

func fileTestDB(t *testing.T, path string, at time.Time) *Store {
	t.Helper()
	opts := defaults()
	opts.Service = fileTestService
	opts.Now = func() time.Time { return at }
	opts.GroupCommit = true
	return openTest(t, path, opts)
}

func fileTestPut(t *testing.T, kind string, data []byte, n uint64, at time.Time) wire.Message {
	t.Helper()
	if kind == filelayout.Index {
		h := filelayout.Digest(data)
		raw, err := json.Marshal(filelayout.Manifest{Version: 1, Bytes: int64(len(data)), SHA256: h, Chunks: []string{h}})
		if err != nil {
			t.Fatal(err)
		}
		data = raw
	}
	m := message(wire.Put, filelayout.Target(kind, filelayout.Digest(data)), n)
	binary.BigEndian.PutUint64(m.Fields[wire.Op], uint64(at.UnixMilli()))
	m.Fields[wire.Format] = []byte{1}
	m.Fields[wire.Match] = make([]byte, 16)
	m.Body = data
	return m
}

func fileTestMaintain(t *testing.T, path string, at time.Time, opts FileMaintenance) FileReport {
	t.Helper()
	r, err := maintainFiles(path, fileTestService, fileOwner.Tenant, opts, at)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestFileQuotaReplayAndRetry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "files.db")
	now := time.UnixMilli(base)
	a := fileTestPut(t, filelayout.Chunk, []byte("abc"), 1, now)
	b := fileTestPut(t, filelayout.Chunk, []byte("def"), 2, now)
	index := fileTestPut(t, filelayout.Index, a.Body, 3, now)
	db := fileTestDB(t, path, now)
	first := expect(t, db, fileOwner, a, wire.Stored)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	limit := uint64(len(a.Body) + len(index.Body))
	r := fileTestMaintain(t, path, now, FileMaintenance{QuotaBytes: &limit})
	if r.UsedBytes != 3 || r.QuotaBytes != limit {
		t.Fatal(r)
	}
	db = fileTestDB(t, path, now)
	expect(t, db, fileOwner, index, wire.Stored)
	expect(t, db, fileOwner, b, wire.Busy)
	expect(t, db, fileOwner, requestRef(t, wire.Check, b), wire.Unseen)
	expect(t, db, fileOwner, message(wire.Read, string(b.Fields[wire.Target]), 0), wire.Missing)
	// 配额满不能屏蔽原回执，也不能改变 create-only PUT 的版本裁决。
	replay := expect(t, db, fileOwner, a, wire.Stored)
	if !bytes.Equal(first.Fields[wire.Version], replay.Fields[wire.Version]) {
		t.Fatal("receipt changed")
	}
	expect(t, db, fileOwner, fileTestPut(t, filelayout.Chunk, a.Body, 4, now), wire.Stale)
	expect(t, db, alice, b, wire.Stored)
	expect(t, db, fileOwner, b, wire.Busy)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if r = fileTestMaintain(t, path, now, FileMaintenance{}); r.UsedBytes != limit || r.QuotaBytes != limit || r.Chunks != 1 || r.Manifests != 1 {
		t.Fatal(r)
	}
	unlimited := uint64(0)
	fileTestMaintain(t, path, now, FileMaintenance{QuotaBytes: &unlimited})
	db = fileTestDB(t, path, now)
	expect(t, db, fileOwner, b, wire.Stored)
	expect(t, db, fileOwner, requestRef(t, wire.Check, b), wire.Stored)
}

func TestFileQuotaConcurrentWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "files.db")
	now := time.UnixMilli(base)
	db := fileTestDB(t, path, now)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	limit := uint64(1)
	fileTestMaintain(t, path, now, FileMaintenance{QuotaBytes: &limit})
	db = fileTestDB(t, path, now)
	ready := make(chan struct{})
	replies := make(chan wire.Code, 8)
	for i := range cap(replies) {
		req := fileTestPut(t, filelayout.Chunk, []byte{byte(i)}, uint64(i+1), now)
		go func() {
			<-ready
			replies <- db.Handle(fileOwner, req).Code
		}()
	}
	close(ready)
	codes := make(map[wire.Code]int)
	for range cap(replies) {
		codes[<-replies]++
	}
	if codes[wire.Stored] != 1 || codes[wire.Busy] != 7 {
		t.Fatal(codes)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if r := fileTestMaintain(t, path, now, FileMaintenance{}); r.UsedBytes != 1 || r.Chunks != 1 {
		t.Fatal(r)
	}
}

// 首次标记后，有的块被清单引用，有的块仍未引用，另有刚写入的新块。
func TestFileGCGraceAndReferences(t *testing.T) {
	path := filepath.Join(t.TempDir(), "files.db")
	start := time.UnixMilli(base)
	gc := FileMaintenance{Collect: true}
	limit := uint64(1024)
	db := fileTestDB(t, path, start)
	a := fileTestPut(t, filelayout.Chunk, []byte("published"), 1, start)
	b := fileTestPut(t, filelayout.Chunk, []byte("orphan"), 2, start)
	expect(t, db, fileOwner, a, wire.Stored)
	expect(t, db, fileOwner, b, wire.Stored)
	expect(t, db, alice, b, wire.Stored)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	// 巡检是只读操作，不能提前启动宽限期。
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if r := fileTestMaintain(t, path, start, FileMaintenance{}); r.Orphans != 2 || r.OrphanBytes != uint64(len(a.Body)+len(b.Body)) {
		t.Fatal(r)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
		t.Fatal("inspection changed database", err)
	}
	fileTestMaintain(t, path, start, FileMaintenance{QuotaBytes: &limit})
	if r := fileTestMaintain(t, path, start, gc); r.Removed != 0 {
		t.Fatal(r)
	}
	mid := start.Add(time.Hour)
	db = fileTestDB(t, path, mid)
	expect(t, db, fileOwner, requestRef(t, wire.Check, b), wire.Stored)
	index := fileTestPut(t, filelayout.Index, a.Body, 3, mid)
	expect(t, db, fileOwner, index, wire.Stored)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	end := start.Add(25 * time.Hour)
	if r := fileTestMaintain(t, path, end.Add(-time.Millisecond), gc); r.Removed != 0 || r.Orphans != 1 {
		t.Fatal(r)
	}
	db = fileTestDB(t, path, end)
	fresh := fileTestPut(t, filelayout.Chunk, []byte("fresh"), 4, end)
	expect(t, db, fileOwner, fresh, wire.Stored)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	r := fileTestMaintain(t, path, end, gc)
	if r.Removed != 1 || r.RemovedBytes != uint64(len(b.Body)) || r.UsedBytes != uint64(len(a.Body)+len(index.Body)+len(fresh.Body)) || r.QuotaBytes != limit {
		t.Fatal(r)
	}
	if r = fileTestMaintain(t, path, end, gc); r.Removed != 0 {
		t.Fatal(r)
	}

	db = fileTestDB(t, path, end)
	for _, m := range []wire.Message{a, fresh, index} {
		v := expect(t, db, fileOwner, message(wire.Read, string(m.Fields[wire.Target]), 0), wire.Value)
		if !bytes.Equal(v.Body, m.Body) {
			t.Fatal("protected content changed")
		}
	}
	expect(t, db, fileOwner, message(wire.Read, string(b.Fields[wire.Target]), 0), wire.Missing)
	expect(t, db, alice, message(wire.Read, string(b.Fields[wire.Target]), 0), wire.Value)
	expect(t, db, fileOwner, requestRef(t, wire.Check, fresh), wire.Stored)
	expect(t, db, fileOwner, requestRef(t, wire.Check, b), wire.Expired)
	// 旧上传端探测过已回收的块，不能据此发布残缺文件。
	bad := fileTestPut(t, filelayout.Index, b.Body, 5, end)
	expect(t, db, fileOwner, bad, wire.Rejected)
	expect(t, db, fileOwner, message(wire.Read, string(bad.Fields[wire.Target]), 0), wire.Missing)
}

func TestFileGCRejectsUntrustedHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "files.db")
	now := time.UnixMilli(base)
	db := fileTestDB(t, path, now)
	a := fileTestPut(t, filelayout.Chunk, []byte("protected"), 1, now)
	b := fileTestPut(t, filelayout.Chunk, []byte("orphan"), 2, now)
	index := fileTestPut(t, filelayout.Index, a.Body, 3, now)
	for _, m := range []wire.Message{a, b, index} {
		expect(t, db, fileOwner, m, wire.Stored)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	gc := FileMaintenance{Collect: true}
	fileTestMaintain(t, path, now, gc)
	if _, err := maintainFiles(path, fileTestService, fileOwner.Tenant, gc, now.Add(-time.Millisecond)); err == nil {
		t.Fatal("clock rollback accepted")
	}
	db = fileTestDB(t, path, now)
	if err := db.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(resources).Delete(resourceKey(fileOwner, a.Fields[wire.Target]))
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := maintainFiles(path, fileTestService, fileOwner.Tenant, gc, now.Add(26*time.Hour)); err == nil {
		t.Fatal("missing referenced chunk accepted")
	}
	db = fileTestDB(t, path, now)
	expect(t, db, fileOwner, message(wire.Read, string(b.Fields[wire.Target]), 0), wire.Value)
}

func TestFileGCCorruptMark(t *testing.T) {
	path := filepath.Join(t.TempDir(), "files.db")
	now := time.UnixMilli(base)
	db := fileTestDB(t, path, now)
	chunk := fileTestPut(t, filelayout.Chunk, []byte("recent"), 1, now)
	expect(t, db, fileOwner, chunk, wire.Stored)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	gc := FileMaintenance{Collect: true}
	fileTestMaintain(t, path, now, gc)
	db = fileTestDB(t, path, now)
	// 修改标记时间以模拟位翻转，不能让一块新内容提前满足回收条件。
	if err := db.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(meta)
		key := []byte("files/gc/" + fileOwner.Tenant + "/" + filelayout.Digest(chunk.Body))
		mark := bytes.Clone(bucket.Get(key))
		if len(mark) < 24 {
			t.Fatal("missing mark")
		}
		clear(mark[:8])
		return bucket.Put(key, mark)
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := maintainFiles(path, fileTestService, fileOwner.Tenant, gc, now); err == nil {
		t.Fatal("corrupt mark accepted")
	}
	db = fileTestDB(t, path, now)
	expect(t, db, fileOwner, requestRef(t, wire.Check, chunk), wire.Stored)
	expect(t, db, fileOwner, message(wire.Read, string(chunk.Fields[wire.Target]), 0), wire.Value)
}

func TestFileGCVersionChanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "files.db")
	now := time.UnixMilli(base)
	db := fileTestDB(t, path, now)
	chunk := fileTestPut(t, filelayout.Chunk, []byte("same content"), 1, now)
	expect(t, db, fileOwner, chunk, wire.Stored)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	gc := FileMaintenance{Collect: true}
	fileTestMaintain(t, path, now, gc)
	later := now.Add(26 * time.Hour)
	db = fileTestDB(t, path, later)
	// 模拟同路径对象丢失后被另一上传者重新创建，旧标记仍存在。
	if err := db.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(resources).Delete(resourceKey(fileOwner, chunk.Fields[wire.Target]))
	}); err != nil {
		t.Fatal(err)
	}
	next := fileTestPut(t, filelayout.Chunk, chunk.Body, 2, later)
	expect(t, db, fileOwner, next, wire.Stored)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if r := fileTestMaintain(t, path, later, gc); r.Removed != 0 || r.Orphans != 1 {
		t.Fatal(r)
	}
	db = fileTestDB(t, path, later)
	expect(t, db, fileOwner, message(wire.Read, string(next.Fields[wire.Target]), 0), wire.Value)
	expect(t, db, fileOwner, requestRef(t, wire.Check, next), wire.Stored)
}

func TestFileQuotaOrdinaryTenant(t *testing.T) {
	// 嵌入式业务使用相同名称的租户，不能自动套用 CLI 的文件写入规则。
	db := newTest(t)
	expect(t, db, fileOwner, message(wire.Put, "/config", 1), wire.Stored)
	expect(t, db, fileOwner, message(wire.Delete, "/config", 2), wire.Removed)
}

// 普通请求与文件服务可以共用目录，不能让镜像绑定使已有文件服务无法重开。
func TestFileHistoryRejectsMirror(t *testing.T) {
	for _, kind := range []string{"resource", "receipt", "quota"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path, mirror := filepath.Join(dir, "server.db"), filepath.Join(dir, "mirror.db")
			now := time.UnixMilli(base)
			req := fileTestPut(t, filelayout.Chunk, []byte("protected"), 1, now)
			check := requestRef(t, wire.Check, req)
			db := fileTestDB(t, path, now)
			switch kind {
			case "resource":
				expect(t, db, fileOwner, req, wire.Stored)
				// 回执已回收，只有资源仍在。
				now = now.Add(24 * time.Hour)
				db.opts.Now = func() time.Time { return now }
				expect(t, db, fileOwner, check, wire.Expired)
				if err := db.db.View(func(tx *bolt.Tx) error {
					if key, _ := tx.Bucket(receipts).Cursor().First(); key != nil {
						t.Fatal("expected resource without receipt")
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			case "receipt":
				expect(t, db, fileOwner, requestRef(t, wire.Seal, req), wire.Sealed)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			limit := uint64(1024)
			if kind == "quota" {
				fileTestMaintain(t, path, now, FileMaintenance{QuotaBytes: &limit})
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := EnableMirror(path, mirror, fileTestService); err == nil {
				t.Fatal("file history accepted by mirror")
			}
			if _, err := os.Stat(mirror); !os.IsNotExist(err) {
				t.Fatal("mirror file created", err)
			}
			if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
				t.Fatal("mirror attempt modified file store", err)
			}
			if kind == "quota" && fileTestMaintain(t, path, now, FileMaintenance{}).QuotaBytes != limit {
				t.Fatal("quota changed")
			}
			db = fileTestDB(t, path, now)
			switch kind {
			case "resource":
				expect(t, db, fileOwner, message(wire.Read, string(req.Fields[wire.Target]), 0), wire.Value)
			case "receipt":
				expect(t, db, fileOwner, check, wire.Sealed)
			case "quota":
				expect(t, db, fileOwner, req, wire.Stored)
			}
		})
	}
}

func TestFileMaintenanceRejectsMirroredWrites(t *testing.T) {
	dir := t.TempDir()
	path, mirror := filepath.Join(dir, "server.db"), filepath.Join(dir, "mirror.db")
	now := time.UnixMilli(base)
	db := fileTestDB(t, path, now)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := EnableMirror(path, mirror, fileTestService); err != nil {
		t.Fatal(err)
	}
	limit := uint64(1024)
	for _, opts := range []FileMaintenance{{QuotaBytes: &limit}, {Collect: true}} {
		if _, err := maintainFiles(path, fileTestService, fileOwner.Tenant, opts, now); err == nil {
			t.Fatal("modified mirrored store through file maintenance")
		}
	}
	opts := defaults()
	opts.Service, opts.MirrorPath = fileTestService, mirror
	db = openTest(t, path, opts)
	expect(t, db, fileOwner, fileTestPut(t, filelayout.Chunk, []byte("reserved"), 2, now), wire.Denied)
	expect(t, db, alice, message(wire.Put, "/config", 1), wire.Stored)
}

func TestFileQuotaInvalidMaintenance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "files.db")
	now := time.UnixMilli(base)
	limit, large := uint64(1024), uint64(1<<40+1)
	db := fileTestDB(t, path, now)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for _, opts := range []FileMaintenance{
		{Collect: true, QuotaBytes: &limit},
		{QuotaBytes: &large},
	} {
		if _, err := maintainFiles(path, fileTestService, fileOwner.Tenant, opts, now); err == nil {
			t.Fatal("invalid maintenance accepted")
		}
	}
	if _, err := maintainFiles(path, fileTestService, "demo", FileMaintenance{Collect: true}, now); err == nil {
		t.Fatal("ordinary tenant accepted")
	}
	fileTestMaintain(t, path, now, FileMaintenance{QuotaBytes: &limit})
	db = fileTestDB(t, path, now)
	// 配额记录损坏不能误判为未设置配额，维护与新增写入都要失败。
	if err := db.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(meta)
		key := quotaKey(fileOwner.Tenant)
		record := bytes.Clone(bucket.Get(key))
		if len(record) < 24 {
			t.Fatal("missing quota")
		}
		record[7] ^= 1
		return bucket.Put(key, record)
	}); err != nil {
		t.Fatal(err)
	}
	chunk := fileTestPut(t, filelayout.Chunk, []byte("fresh"), 1, now)
	expect(t, db, fileOwner, chunk, wire.Unavailable)
	expect(t, db, fileOwner, message(wire.Read, string(chunk.Fields[wire.Target]), 0), wire.Missing)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := maintainFiles(path, fileTestService, fileOwner.Tenant, FileMaintenance{Collect: true}, now); err == nil {
		t.Fatal("corrupt quota accepted")
	}
}
