package store

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
	bolt "go.etcd.io/bbolt"
)

func mirrorFixture(t *testing.T) (string, Options) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "store.db")
	opts := defaults()
	if err := openTest(t, path, opts).Close(); err != nil {
		t.Fatal(err)
	}
	opts.MirrorPath = filepath.Join(dir, "mirror.db")
	if err := EnableMirror(path, opts.MirrorPath, opts.Service); err != nil {
		t.Fatal(err)
	}
	return path, opts
}

func rejectMirrorOpen(t *testing.T, path string, opts Options) {
	t.Helper()
	if s, err := Open(path, opts); err == nil {
		_ = s.Close()
		t.Fatal("accepted an invalid mirror or stale local store")
	}
}

func restoreTestMirror(t *testing.T, opts Options) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "restored.db")
	if err := RestoreMirror(opts.MirrorPath, path, opts.Service); err != nil {
		t.Fatal(err)
	}
	return path
}

// 分别在本地事务提交前、仅本地已提交、全量镜像已同步并确认后三个位置
// 直接退出。接管端只获得镜像，不得从原业务库推断是否已提交。
func TestMirrorTakeover(t *testing.T) {
	req := message(wire.Call, "/jobs", 1)
	if phase := os.Getenv("TERN_MIRROR_TEST_PHASE"); phase != "" {
		opts := defaults()
		opts.MirrorPath = os.Getenv("TERN_MIRROR_TEST_COPY")
		calls := 0
		opts.Now = func() time.Time {
			calls++
			if phase == "before" && calls == 2 {
				os.Exit(72)
			}
			return time.UnixMilli(base)
		}
		s := openTest(t, os.Getenv("TERN_MIRROR_TEST_PATH"), opts)
		if phase == "staged" {
			raw, err := wire.Encode(req)
			if err != nil {
				t.Fatal(err)
			}
			op := &writeRequest{id: alice, req: req, raw: raw}
			s.commitLocal([]*writeRequest{op})
			if op.response.Code != wire.Result {
				t.Fatalf("local commit got %s", op.response.Code)
			}
			os.Exit(72)
		}
		expect(t, s, alice, req, wire.Result)
		if phase == "after" {
			os.Exit(72)
		}
		t.Fatal("crash point missed")
	}
	for _, phase := range []string{"before", "staged", "after"} {
		t.Run(phase, func(t *testing.T) {
			path, opts := mirrorFixture(t)
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestMirrorTakeover$")
			cmd.Env = append(os.Environ(), "TERN_MIRROR_TEST_PHASE="+phase,
				"TERN_MIRROR_TEST_PATH="+path, "TERN_MIRROR_TEST_COPY="+opts.MirrorPath)
			out, err := cmd.CombinedOutput()
			var ee *exec.ExitError
			if !errors.As(err, &ee) || ee.ExitCode() != 72 {
				t.Fatalf("child: %v %s", err, out)
			}
			if phase == "staged" {
				rejectMirrorOpen(t, path, opts)
			}
			s := openTest(t, restoreTestMirror(t, opts), opts)
			check := requestRef(t, wire.Check, req)
			read := message(wire.Read, "/jobs/1", 0)
			if phase == "after" {
				expect(t, s, alice, check, wire.Result)
				expect(t, s, alice, read, wire.Value)
			} else {
				expect(t, s, alice, check, wire.Unseen)
				expect(t, s, alice, read, wire.Missing)
			}
			expect(t, s, alice, req, wire.Result)
			expect(t, s, alice, req, wire.Result)
			expect(t, s, alice, read, wire.Value)
			expect(t, s, alice, message(wire.Read, "/jobs/2", 0), wire.Missing)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			rejectMirrorOpen(t, path, opts)
		})
	}
}

func TestMirrorRejectsStaleOrIncomplete(t *testing.T) {
	t.Run("binding", func(t *testing.T) {
		path, opts := mirrorFixture(t)
		rejectMirrorOpen(t, path, defaults())
		_, unrelated := mirrorFixture(t)
		rejectMirrorOpen(t, path, unrelated)
		wrong := opts
		wrong.Service = "other"
		rejectMirrorOpen(t, path, wrong)
		missing := filepath.Join(t.TempDir(), "missing.db")
		rejectMirrorOpen(t, missing, opts)
		wrong = opts
		wrong.MirrorPath = missing
		rejectMirrorOpen(t, path, wrong)
		if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("created missing mirror or primary")
		}
		if err := RestoreMirror(opts.MirrorPath, path, opts.Service); err == nil {
			t.Fatal("overwrote existing store")
		}
	})
	t.Run("stale", func(t *testing.T) {
		path, opts := mirrorFixture(t)
		old := restoreTestMirror(t, opts)
		opts.MaxReceiptsPerPrincipal = 1
		s := openTest(t, path, opts)
		m := message(wire.Call, "/jobs", 1)
		expect(t, s, alice, m, wire.Result)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		rejectMirrorOpen(t, old, opts)
		opts.MaxReceiptsPerPrincipal = 0
		rejectMirrorOpen(t, old, opts)
		expect(t, openTest(t, path, opts), alice, requestRef(t, wire.Check, m), wire.Result)
	})
	t.Run("digest", func(t *testing.T) {
		path, opts := mirrorFixture(t)
		g, err := openMirror(opts.MirrorPath, false)
		if err != nil {
			t.Fatal(err)
		}
		err = g.db.Update(func(tx *bolt.Tx) error {
			b := tx.Bucket(mirrorKey)
			data := bytes.Clone(b.Get(imageKey))
			data[len(data)-1] ^= 1
			return b.Put(imageKey, data)
		})
		if err = errors.Join(err, g.db.Close()); err != nil {
			t.Fatal(err)
		}
		rejectMirrorOpen(t, path, opts)
		dst := filepath.Join(t.TempDir(), "invalid.db")
		if err := RestoreMirror(opts.MirrorPath, dst, opts.Service); err == nil {
			t.Fatal("restored image with mismatched digest")
		}
		if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("published invalid image")
		}
	})
}

func TestMirrorRestoresReceiptLimits(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.db")
	mirror := filepath.Join(dir, "copy.db")
	restored := filepath.Join(dir, "restored.db")
	opts := defaults()
	s := openTest(t, path, opts)
	a := message(wire.Call, "/jobs", 1)
	b := message(wire.Call, "/jobs", 2)
	expect(t, s, alice, a, wire.Result)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := EnableMirror(path, mirror, opts.Service); err != nil {
		t.Fatal(err)
	}
	opts.MirrorPath = mirror
	opts.MaxReceiptsPerPrincipal, opts.MaxSealsPerPrincipal = 1, 1
	s = openTest(t, path, opts)
	expect(t, s, alice, b, wire.Busy)
	expect(t, s, alice, requestRef(t, wire.Seal, b), wire.Sealed)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := RestoreMirror(mirror, restored, opts.Service); err != nil {
		t.Fatal(err)
	}
	s = openTest(t, restored, opts)
	expect(t, s, alice, a, wire.Result)
	expect(t, s, alice, b, wire.Sealed)
	c := message(wire.Call, "/jobs", 3)
	expect(t, s, alice, c, wire.Busy)
	expect(t, s, alice, requestRef(t, wire.Seal, c), wire.Busy)
	expect(t, s, alice, message(wire.Read, "/jobs/2", 0), wire.Missing)
}

func TestMirrorPublishFailure(t *testing.T) {
	path, opts := mirrorFixture(t)
	old := restoreTestMirror(t, opts)
	s := openTest(t, path, opts)
	a := message(wire.Call, "/jobs", 1)
	b := message(wire.Call, "/jobs", 2)
	expect(t, s, alice, a, wire.Result)
	// 等首次可用性检查通过，再在本地事务复核授权时断开镜像。
	// 直接提前关闭会在进入写事务前返回，不能覆盖本地先提交的窗口。
	var closeErr error
	checks := 0
	s.opts.Authorize = func(_ Identity, _ wire.Message) bool {
		checks++
		if checks == 2 {
			closeErr = s.mirror.db.Close()
		}
		return true
	}
	expect(t, s, alice, b, wire.Unavailable)
	if checks != 2 || closeErr != nil {
		t.Fatalf("missed mirror failure: checks=%d err=%v", checks, closeErr)
	}
	for _, req := range []wire.Message{requestRef(t, wire.Check, a), requestRef(t, wire.Seal, b),
		message(wire.Read, "/jobs/1", 0), message(wire.Read, "/jobs/2", 0), a} {
		expect(t, s, alice, req, wire.Unavailable)
	}
	dst := filepath.Join(t.TempDir(), "backup.db")
	if _, err := s.Backup(dst); err == nil {
		t.Fatal("published backup from an unsynchronized store")
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("left an untrusted backup")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	rejectMirrorOpen(t, old, opts)
	rejectMirrorOpen(t, path, opts)
	recovered := openTest(t, restoreTestMirror(t, opts), opts)
	expect(t, recovered, alice, requestRef(t, wire.Check, a), wire.Result)
	expect(t, recovered, alice, requestRef(t, wire.Check, b), wire.Unseen)
	expect(t, recovered, alice, message(wire.Read, "/jobs/2", 0), wire.Missing)
}

func TestMirrorPublishWindow(t *testing.T) {
	for _, tc := range []struct {
		name string
		at   int64
	}{
		{"boundary", base + keepMS},
		{"rollback", base - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, opts := mirrorFixture(t)
			calls := 0
			opts.Now = func() time.Time {
				calls++
				// 本地受理和本地提交正常，镜像事务的最终复查时越界。
				if calls >= 3 {
					return time.UnixMilli(tc.at)
				}
				return time.UnixMilli(base)
			}
			s := openTest(t, path, opts)
			m := message(wire.Call, "/jobs", 1)
			expect(t, s, alice, requestRef(t, wire.Seal, m), wire.Unavailable)
			if calls < 3 {
				t.Fatal("publication time not sampled")
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			rejectMirrorOpen(t, path, opts)
			now := int64(base)
			opts.Now = func() time.Time { return time.UnixMilli(now) }
			recovered := openTest(t, restoreTestMirror(t, opts), opts)
			check := requestRef(t, wire.Check, m)
			if tc.at == base+keepMS {
				// 镜像未发布该封存，但已经观察到到期，不能在回拨后重新受理。
				expect(t, recovered, alice, check, wire.Unavailable)
				now = tc.at
				expect(t, recovered, alice, check, wire.Expired)
				return
			}
			expect(t, recovered, alice, check, wire.Unseen)
		})
	}
}

func TestMirrorPublishedClockAcrossReopen(t *testing.T) {
	path, opts := mirrorFixture(t)
	const published = base + 10_000
	calls := 0
	opts.Now = func() time.Time {
		calls++
		if calls < 3 {
			return time.UnixMilli(base)
		}
		return time.UnixMilli(published)
	}
	s := openTest(t, path, opts)
	req := message(wire.Call, "/jobs", 1)
	expect(t, s, alice, req, wire.Result)
	if calls < 3 {
		t.Fatal("publication time not sampled")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// 新节点时间比本地提交时刻晚，却早于镜像确认时刻。
	now := int64(published - 1)
	opts.Now = func() time.Time { return time.UnixMilli(now) }
	reopened := openTest(t, path, opts)
	check := requestRef(t, wire.Check, req)
	expect(t, reopened, alice, check, wire.Unavailable)
	now++
	expect(t, reopened, alice, check, wire.Result)
}

func TestMirrorWatermark(t *testing.T) {
	path, opts := mirrorFixture(t)
	for _, test := range []struct{ limit, want int64 }{
		{0, MirrorWatermark}, {2 * MirrorWatermark, MirrorWatermark}, {1, 1},
	} {
		opts.MaxDBBytes = test.limit
		s := openTest(t, path, opts)
		if got := s.opts.MaxDBBytes; got != test.want {
			t.Fatalf("effective limit %d, want %d", got, test.want)
		}
		if test.limit == 1 {
			expect(t, s, alice, message(wire.Call, "/jobs", 1), wire.Busy)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	opts.MaxDBBytes = 2 * MirrorWatermark
	opts.RecoveryReserveBytes = MirrorWatermark
	rejectMirrorOpen(t, path, opts)
}

func copyWithoutLatestMeta(t *testing.T, path string) string {
	t.Helper()
	db, err := bolt.Open(path, 0600, &bolt.Options{ReadOnly: true, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	pageSize := db.Info().PageSize
	var page int
	err = db.View(func(tx *bolt.Tx) error {
		page = tx.ID() % 2
		return nil
	})
	if err = errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// 保留 bbolt 16 字节页头。连页号也损坏时 tx.Check 会拒绝整个文件。
	const pageHeader = 16
	clear(data[page*pageSize+pageHeader : (page+1)*pageSize])
	dst := filepath.Join(t.TempDir(), "single-meta.db")
	if err = os.WriteFile(dst, data, 0600); err != nil {
		t.Fatal(err)
	}
	return dst
}

func TestMirrorMarkerSurvivesMetaLoss(t *testing.T) {
	// 刚启用镜像、尚无业务写入时，主库备用元页也必须保留绑定。
	path, _ := mirrorFixture(t)
	damaged := copyWithoutLatestMeta(t, path)
	rejectMirrorOpen(t, damaged, defaults())
}

func TestMirrorLatestMetaLoss(t *testing.T) {
	// bbolt 回退到另一页后，不能令已返回 RESULT 的请求变成 UNSEEN。
	path, opts := mirrorFixture(t)
	s := openTest(t, path, opts)
	req := message(wire.Call, "/jobs", 1)
	expect(t, s, alice, req, wire.Result)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	opts.MirrorPath = copyWithoutLatestMeta(t, opts.MirrorPath)
	recovered := openTest(t, restoreTestMirror(t, opts), opts)
	expect(t, recovered, alice, requestRef(t, wire.Check, req), wire.Result)
	expect(t, recovered, alice, req, wire.Result)
	expect(t, recovered, alice, message(wire.Read, "/jobs/2", 0), wire.Missing)
}

// 本地事务读到异常回执时，不能把已损坏的数据覆盖到最后一份已确认的镜像。
func TestMirrorLocalCommitFailure(t *testing.T) {
	path, opts := mirrorFixture(t)
	db := openTest(t, path, opts)
	req := message(wire.Call, "/jobs", 1)
	expect(t, db, alice, req, wire.Result)
	if err := db.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(receipts)
		k, _ := b.Cursor().First()
		return b.Put(bytes.Clone(k), []byte("bad"))
	}); err != nil {
		t.Fatal(err)
	}
	check := requestRef(t, wire.Check, req)
	expect(t, db, alice, check, wire.Unavailable)
	expect(t, db, alice, message(wire.Read, "/jobs/1", 0), wire.Unavailable)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	rejectMirrorOpen(t, path, opts)
	restored := openTest(t, restoreTestMirror(t, opts), opts)
	expect(t, restored, alice, check, wire.Result)
	expect(t, restored, alice, message(wire.Read, "/jobs/2", 0), wire.Missing)
}
