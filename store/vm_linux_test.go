package store

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
)

// 只接受试验虚拟机的专用挂载。禁止在宿主机或普通 go test 中填充磁盘。
func TestVirtualDisk(t *testing.T) {
	phase := os.Getenv("TERN_VM_PHASE")
	if phase == "" {
		t.Skip("run in a disposable guest with benchmarks/powercut.py")
	}
	cmdline, err := os.ReadFile("/proc/cmdline")
	traced := phase == "sync" || phase == "meta"
	if err != nil || !bytes.Contains(cmdline, []byte("rdinit=/tern-init ")) || (!traced && os.Getppid() != 1) {
		t.Fatal("missing isolated guest init")
	}
	const root = "/tern-disk"
	var fs syscall.Statfs_t
	if err := syscall.Statfs(root, &fs); err != nil || fs.Type != 0xef53 || fs.Blocks == 0 ||
		fs.Bsize != 4096 || fs.Blocks > 8192 {
		t.Fatal("expected dedicated 32 MiB ext4 disk")
	}
	dir := filepath.Join(root, "run")
	if phase == "full" {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		testFull(t, dir)
		openTest(t, filepath.Join(dir, "sync.db"), defaults())
		openTest(t, filepath.Join(dir, "meta.db"), defaults())
		return
	}
	if traced {
		testSyncFailure(t, filepath.Join(dir, phase+".db"), phase == "meta")
		return
	}
	path := filepath.Join(dir, "power.db")
	opts := defaults()
	opts.GroupCommit = true
	req := message(wire.Call, "/jobs", 701)
	check := requestRef(t, wire.Check, req)
	switch phase {
	case "before":
		// 使用测试时钟在回执已暂存、提交前精确停住，不关闭数据库。
		count := 0
		opts.Now = func() time.Time {
			count++
			if count == 2 {
				awaitingPowerCut("before")
			}
			return time.UnixMilli(base)
		}
		s := openTest(t, path, opts)
		syscall.Sync()
		s.Handle(alice, req)
		t.Fatal("missed before-commit stop")
	case "after", "verify":
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
		s := openTest(t, path, opts)
		if phase == "after" {
			expect(t, s, alice, check, wire.Unseen)
			expect(t, s, alice, message(wire.Read, "/jobs/1", 0), wire.Missing)
			t.Log("uncommitted operation absent after reboot")
			jobOne(t, expect(t, s, alice, req, wire.Result))
			awaitingPowerCut("after")
		}
		jobOne(t, expect(t, s, alice, check, wire.Result))
		jobOne(t, expect(t, s, alice, req, wire.Result))
		got := expect(t, s, alice, message(wire.Read, "/jobs/1", 0), wire.Value)
		if !bytes.Equal(got.Body, req.Body) {
			t.Fatal("wrong committed body")
		}
		expect(t, s, alice, message(wire.Read, "/jobs/2", 0), wire.Missing)
		t.Log("committed receipt and job 1 survived, no job 2")
	default:
		t.Fatal("unknown guest phase")
	}
}

// 在来宾内分别对数据页、元数据页同步注入 EIO，先查证事务状态再恢复。
func testSyncFailure(t *testing.T, path string, metadata bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	db := openTest(t, path, defaults())
	req := message(wire.Call, "/jobs", 703)
	check := requestRef(t, wire.Check, req)
	expect(t, db, alice, req, wire.Unavailable)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = openTest(t, path, defaults())
	r := db.Handle(alice, check)
	t.Logf("injected EIO metadata=%t: UNAVAILABLE, reopened CHECK=%s", metadata, r.Code)
	switch {
	case r.Code == wire.Unseen:
		expect(t, db, alice, message(wire.Read, "/jobs/1", 0), wire.Missing)
	case metadata && r.Code == wire.Result:
		// 元数据页已写入但同步失败，重新打开时可能仍有完整事务。
		jobOne(t, r)
		value := expect(t, db, alice, message(wire.Read, "/jobs/1", 0), wire.Value)
		if !bytes.Equal(value.Body, req.Body) {
			t.Fatal("inconsistent task after metadata sync error")
		}
	default:
		t.Fatal("unexpected receipt after sync error")
	}
	jobOne(t, expect(t, db, alice, req, wire.Result))
	jobOne(t, expect(t, db, alice, check, wire.Result))
	expect(t, db, alice, message(wire.Read, "/jobs/2", 0), wire.Missing)
	t.Log("one task after replay with original operation ID")
}

func awaitingPowerCut(phase string) {
	fmt.Println("TERN-CUT-" + phase)
	time.Sleep(time.Minute)
	panic("host did not terminate the VM")
}

func jobOne(t *testing.T, r wire.Message) {
	t.Helper()
	if string(r.Body) != `{"job":1}` {
		t.Fatalf("unexpected task receipt %s", r.Body)
	}
}

func testFull(t *testing.T, dir string) {
	path := filepath.Join(dir, "full.db")
	opts := defaults()
	opts.GroupCommit = true
	db := openTest(t, path, opts)
	req := message(wire.Call, "/jobs", 700)
	req.Body = append(append([]byte(`{"body":"`), bytes.Repeat([]byte{'a'}, 256<<10)...), '"', '}')
	check := requestRef(t, wire.Check, req)
	fill, err := os.OpenFile(filepath.Join(dir, "reserve"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer fill.Close()
	// 逐步减小分配单元，确认内核拒绝最后一个 4 KiB 块。
	syscall.Sync()
	var off int64
	for _, size := range []int64{1 << 20, 4096} {
		for {
			err = syscall.Fallocate(int(fill.Fd()), 0, off, size)
			if errors.Is(err, syscall.ENOSPC) {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			off += size
			if off >= 32<<20 {
				t.Fatal("disk size guard")
			}
		}
	}
	if off == 0 {
		t.Fatal("no blocks reserved")
	}
	t.Logf("ext4 ENOSPC after reserving %d bytes", off)
	expect(t, db, alice, req, wire.Unavailable)
	if err := fill.Truncate(0); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = openTest(t, path, opts)
	expect(t, db, alice, check, wire.Unseen)
	expect(t, db, alice, message(wire.Read, "/jobs/1", 0), wire.Missing)
	jobOne(t, expect(t, db, alice, req, wire.Result))
	jobOne(t, expect(t, db, alice, check, wire.Result))
	jobOne(t, expect(t, db, alice, req, wire.Result))
	expect(t, db, alice, message(wire.Read, "/jobs/2", 0), wire.Missing)
	t.Log("UNAVAILABLE then UNSEEN after reopen, retried once with original receipt")
}
