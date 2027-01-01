package store

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
)

// 默认只写 2 MiB。显式设置 TERN_LARGE_RECOVERY_MIB=1024 可复测 1 GiB 有效正文。
// 临时卷必须支持硬链接，并留足原库、快照、恢复库和损坏试验暂存文件的空间。
func TestLargeSnapshotRecovery(t *testing.T) {
	count := 2
	if raw, ok := os.LookupEnv("TERN_LARGE_RECOVERY_MIB"); ok {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 1024 {
			t.Fatal("TERN_LARGE_RECOVERY_MIB must be an integer from 1 to 1024")
		}
		count = n
	}
	const size = 1 << 20
	dir := t.TempDir()
	source := filepath.Join(dir, "source.db")
	image := filepath.Join(dir, "image.db")
	dst := filepath.Join(dir, "restored.db")
	// 逐条生成可复现的合成正文，仅保留每条写入的预期版本。
	put := func(i int) wire.Message {
		t.Helper()
		// 最后一笔覆盖第一条资源，专门验证历史回执与当前版本的区别。
		req := message(wire.Put, "/large/"+strconv.Itoa(i%count), uint64(i+1))
		req.Fields[wire.Format] = []byte{1}
		req.Body = make([]byte, size)
		var seed [32]byte
		binary.BigEndian.PutUint64(seed[:], uint64(i+1))
		if n, err := rand.NewChaCha8(seed).Read(req.Body); n != size || err != nil {
			t.Fatal("generate payload", n, err)
		}
		return req
	}
	db := openTest(t, source, defaults())
	versions := make([][]byte, count+1)
	start := time.Now()
	for i := range versions {
		v := expect(t, db, alice, put(i), wire.Stored).Fields[wire.Version]
		if len(v) != 16 {
			t.Fatalf("invalid version for write %d", i)
		}
		versions[i] = bytes.Clone(v)
	}
	if bytes.Equal(versions[0], versions[count]) {
		t.Fatal("overwrite reused the initial version")
	}
	t.Logf("live_mib=%d puts=%d populate=%s", count, len(versions), time.Since(start))
	start = time.Now()
	record, err := db.Backup(image)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("snapshot_bytes=%d backup=%s", record.Bytes, time.Since(start))
	if record.Bytes < int64(count)*size {
		t.Fatal("snapshot smaller than live data")
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	if err := RestoreSnapshot(image, dst, record); err != nil {
		t.Fatal(err)
	}
	restore := time.Since(start)
	start = time.Now()
	restored := openTest(t, dst, defaults())
	t.Logf("restore=%s open=%s", restore, time.Since(start))
	checkVersion := func(i int, reply wire.Message) {
		t.Helper()
		if !bytes.Equal(reply.Fields[wire.Version], versions[i]) {
			t.Fatalf("unexpected %s version for write %d", reply.Code, i)
		}
	}
	start = time.Now()
	checkVersion(0, expect(t, restored, alice, put(0), wire.Stored))
	for i := range versions {
		req := put(i)
		checkVersion(i, expect(t, restored, alice, requestRef(t, wire.Check, req), wire.Stored))
		if i == 0 {
			continue // 资源 0 的当前正文来自最后一笔写入。
		}
		read := message(wire.Read, string(req.Fields[wire.Target]), 0)
		current := expect(t, restored, alice, read, wire.Value)
		checkVersion(i, current)
		if !bytes.Equal(current.Body, req.Body) || !bytes.Equal(current.Fields[wire.Format], req.Fields[wire.Format]) {
			t.Fatalf("content mismatch for write %d", i)
		}
	}
	t.Logf("checks=%d reads=%d replay=1 verify=%s", len(versions), count, time.Since(start))

	// 恢复后按当前版本继续写，再重开验证新提交与旧回执都可用。
	start = time.Now()
	next := message(wire.Put, "/large/0", uint64(count+2))
	next.Fields[wire.Match] = versions[count]
	latest := expect(t, restored, alice, next, wire.Stored).Fields[wire.Version]
	for _, version := range versions {
		if bytes.Equal(latest, version) {
			t.Fatal("reused version after restore")
		}
	}
	if err := restored.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openTest(t, dst, defaults())
	checkVersion(count, expect(t, reopened, alice, requestRef(t, wire.Check, put(count)), wire.Stored))
	current := expect(t, reopened, alice, message(wire.Read, "/large/0", 0), wire.Value)
	if !bytes.Equal(current.Body, next.Body) || !bytes.Equal(current.Fields[wire.Version], latest) {
		t.Fatal("lost conditional update on reopen")
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	t.Logf("conditional_write_and_reopen=%s", time.Since(start))

	// 只破坏该测试的临时快照，保持文件长度不变。拒绝时不可发布或遗留临时副本。
	f, err := os.OpenFile(image, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	offset := record.Bytes / 2
	if _, err = f.ReadAt(b[:], offset); err == nil {
		b[0] ^= 1
		_, err = f.WriteAt(b[:], offset)
	}
	if err = errors.Join(err, f.Close()); err != nil {
		t.Fatal(err)
	}
	rejected := filepath.Join(dir, "rejected.db")
	start = time.Now()
	if err := RestoreSnapshot(image, rejected, record); !errors.Is(err, errHistory) {
		t.Fatalf("expected corrupt snapshot rejection, got %v", err)
	}
	if _, err := os.Stat(rejected); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected restore target: %v", err)
	}
	if files, err := filepath.Glob(filepath.Join(dir, ".tern-snapshot-*")); err != nil || len(files) != 0 {
		t.Fatalf("staging file cleanup: count=%d err=%v", len(files), err)
	}
	t.Logf("corrupt_rejected=%s", time.Since(start))
}
