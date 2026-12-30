package store

import (
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
	bolt "go.etcd.io/bbolt"
)

func TestWindowCheckedAfterWaitingForWriter(t *testing.T) {
	var now atomic.Int64
	now.Store(base + firstWriteMS - 1)
	started := make(chan struct{}, 1)
	opts := defaults()
	opts.Now = func() time.Time { return time.UnixMilli(now.Load()) }
	opts.Authorize = func(Identity, wire.Message) bool {
		select {
		case started <- struct{}{}:
		default:
		}
		return true
	}
	db := openTest(t, filepath.Join(t.TempDir(), "wait.db"), opts)
	req := message(wire.Put, "/x", 1)
	result := make(chan wire.Message, 1)
	// 持有唯一写事务。请求已通过首次授权，但尚未获得排他访问权。
	err := db.db.Update(func(_ *bolt.Tx) error {
		go func() { result <- db.Handle(alice, req) }()
		select {
		case <-started:
			now.Store(base + firstWriteMS)
			return nil
		case <-time.After(5 * time.Second):
			return errors.New("first authorization not reached")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := <-result; got.Code != wire.Expired {
		t.Fatalf("late writer got %s", got.Code)
	}
	expect(t, db, alice, message(wire.Read, "/x", 0), wire.Missing)
}

func TestAdmissionAndRetention(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clock.db")
	opts := defaults()
	now := int64(base - futureMS - 1)
	opts.Now = func() time.Time { return time.UnixMilli(now) }
	db := openTest(t, path, opts)
	original := message(wire.Put, "/x", 1)
	second := message(wire.Put, "/x", 2)
	late := message(wire.Put, "/x", 3)
	expect(t, db, alice, original, wire.Early)
	overflow := message(wire.Put, "/x", 4)
	binary.BigEndian.PutUint64(overflow.Fields[wire.Op], ^uint64(0))
	expect(t, db, alice, overflow, wire.Early)
	now++
	expect(t, db, alice, original, wire.Stored)
	now = base + firstWriteMS - 1
	expect(t, db, alice, second, wire.Stored)
	now++
	expect(t, db, alice, original, wire.Stored)
	expect(t, db, alice, late, wire.Expired)
	expect(t, db, alice, requestRef(t, wire.Check, late), wire.Unseen)
	expect(t, db, alice, requestRef(t, wire.Seal, late), wire.Sealed)
	now = base + keepMS - 1
	expect(t, db, alice, requestRef(t, wire.Check, original), wire.Stored)
	expect(t, db, alice, late, wire.Sealed)
	now++
	expect(t, db, alice, original, wire.Expired)
	expect(t, db, alice, requestRef(t, wire.Check, original), wire.Expired)
	expect(t, db, alice, requestRef(t, wire.Seal, late), wire.Expired)
	expect(t, db, alice, message(wire.Put, "/different", 1), wire.Expired)
	if err := db.db.View(func(tx *bolt.Tx) error {
		if k, _ := tx.Bucket(receipts).Cursor().First(); k != nil {
			t.Error("receipts were not removed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	now = base
	db = openTest(t, path, opts)
	expect(t, db, alice, original, wire.Unavailable)
	expect(t, db, alice, requestRef(t, wire.Check, late), wire.Unavailable)
	now = base + keepMS
	expect(t, db, alice, original, wire.Expired)
	expect(t, db, alice, message(wire.Read, "/x", 0), wire.Value)
}

func TestExpiryAtCommit(t *testing.T) {
	for _, method := range []wire.Code{wire.Call, wire.Seal} {
		t.Run(method.String(), func(t *testing.T) {
			opts := defaults()
			count := 0
			opts.Now = func() time.Time {
				count++
				if count == 1 {
					return time.UnixMilli(base)
				}
				if count == 2 {
					return time.UnixMilli(base + keepMS)
				}
				return time.UnixMilli(base)
			}
			path := filepath.Join(t.TempDir(), "rollback.db")
			db := openTest(t, path, opts)
			m := message(wire.Call, "/jobs", 1)
			if method == wire.Seal {
				m = requestRef(t, wire.Seal, m)
			}
			expect(t, db, alice, m, wire.Expired)
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			db = openTest(t, path, opts)
			expect(t, db, alice, message(wire.Read, "/jobs/1", 0), wire.Missing)
			expect(t, db, alice, m, wire.Unavailable)
		})
	}
}

// 子进程在写入事务回调的末尾，或 Handle 成功返回后立即退出，不调用 Close。
func TestProcessExit(t *testing.T) {
	request := message(wire.Call, "/jobs", 1)
	if phase := os.Getenv("TERN_STORE_TEST_PHASE"); phase != "" {
		opts := defaults()
		clockCalls := 0
		opts.Now = func() time.Time {
			clockCalls++
			if phase == "before" && clockCalls == 2 {
				os.Exit(71)
			}
			return time.UnixMilli(base)
		}
		db := openTest(t, os.Getenv("TERN_STORE_TEST_PATH"), opts)
		expect(t, db, alice, request, wire.Result)
		if phase == "after" {
			os.Exit(71)
		}
		t.Fatal("crash point missed")
	}
	for _, phase := range []string{"before", "after"} {
		t.Run(phase, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "crash.db")
			cmd := exec.Command(os.Args[0], "-test.run=^TestProcessExit$")
			cmd.Env = append(os.Environ(), "TERN_STORE_TEST_PHASE="+phase, "TERN_STORE_TEST_PATH="+path)
			output, err := cmd.CombinedOutput()
			var ee *exec.ExitError
			if !errors.As(err, &ee) || ee.ExitCode() != 71 {
				t.Fatalf("child: %v %s", err, output)
			}
			db := openTest(t, path, defaults())
			lookup := requestRef(t, wire.Check, request)
			read := message(wire.Read, "/jobs/1", 0)
			if phase == "before" {
				expect(t, db, alice, lookup, wire.Unseen)
				expect(t, db, alice, read, wire.Missing)
			} else {
				expect(t, db, alice, lookup, wire.Result)
				expect(t, db, alice, read, wire.Value)
			}
			expect(t, db, alice, request, wire.Result)
			expect(t, db, alice, read, wire.Value)
			expect(t, db, alice, message(wire.Read, "/jobs/2", 0), wire.Missing)
		})
	}
}
