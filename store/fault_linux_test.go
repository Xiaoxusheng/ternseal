package store

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/Xiaoxusheng/ternseal/wire"
)

// 只限制子进程的普通文件写入。内核在写入时返回 EFBIG，不填满磁盘、不改宿主机配额。
func TestDiskWriteFailure(t *testing.T) {
	req := message(wire.Call, "/jobs", 1)
	if path := os.Getenv("TERN_TEST_DISK_PATH"); path != "" {
		db := openTest(t, path, defaults())
		probe, err := os.CreateTemp(filepath.Dir(path), "probe-*")
		if err != nil {
			t.Fatal(err)
		}
		defer probe.Close()
		var limit syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
			t.Fatal(err)
		}
		signal.Ignore(syscall.SIGXFSZ)
		limit.Cur = 0
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
			t.Fatal(err)
		}
		if _, err := probe.Write([]byte{1}); !errors.Is(err, syscall.EFBIG) {
			t.Fatalf("expected EFBIG writing the test file, got %v", err)
		}
		expect(t, db, alice, req, wire.Unavailable)
		return
	}

	path := filepath.Join(t.TempDir(), "fault.db")
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDiskWriteFailure$")
	cmd.Env = append(os.Environ(), "TERN_TEST_DISK_PATH="+path)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("fault subprocess: %v %s", err, output)
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() == 0 {
		t.Fatal("subprocess did not leave a database", err)
	}
	db := openTest(t, path, defaults())
	check := requestRef(t, wire.Check, req)
	expect(t, db, alice, check, wire.Unseen)
	expect(t, db, alice, message(wire.Read, "/jobs/1", 0), wire.Missing)
	for _, op := range []wire.Message{req, check, req} {
		got := expect(t, db, alice, op, wire.Result)
		if string(got.Body) != "{\"job\":1}" {
			t.Fatalf("failed write affected task counter: %s", got.Body)
		}
	}
	expect(t, db, alice, message(wire.Read, "/jobs/2", 0), wire.Missing)
	t.Log("kernel write limit: EFBIG, reply UNAVAILABLE, reopened UNSEEN, original retry created exactly job 1")
}
