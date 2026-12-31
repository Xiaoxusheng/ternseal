package store

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
	bolt "go.etcd.io/bbolt"
)

func TestReceiptLimitsGroup(t *testing.T) {
	opts := defaults()
	opts.GroupCommit = true
	opts.MaxReceiptsPerPrincipal, opts.MaxSealsPerPrincipal = 1, 1
	s := openTest(t, filepath.Join(t.TempDir(), "group.db"), opts)
	a := message(wire.Call, "/jobs", 1)
	b := message(wire.Call, "/jobs", 2)
	c := message(wire.Call, "/jobs", 3)
	res := queueWrites(t, s, nil, a, a, b, requestRef(t, wire.Check, b), requestRef(t, wire.Seal, b),
		requestRef(t, wire.Check, a), requestRef(t, wire.Seal, a), b, requestRef(t, wire.Seal, c))
	for i, want := range []wire.Code{wire.Result, wire.Result, wire.Busy, wire.Unseen, wire.Sealed,
		wire.Result, wire.Result, wire.Sealed, wire.Busy} {
		if res[i].Code != want {
			t.Fatalf("reply %d got %s, want %s", i, res[i].Code, want)
		}
	}
	expect(t, s, alice, message(wire.Read, "/jobs/2", 0), wire.Missing)
	expect(t, s, alice, requestRef(t, wire.Check, c), wire.Unseen)
	expect(t, s, alice, message(wire.Put, "/conflict", 1), wire.Conflict)
	expired := message(wire.Put, "/data", 4)
	binary.BigEndian.PutUint64(expired.Fields[wire.Op], base-firstWriteMS)
	expect(t, s, alice, expired, wire.Expired)
	// 租户和主体分别隔离，不能将 ("a","bc") 与 ("ab","c") 合并。
	for _, id := range []Identity{{"a", "bc"}, {"ab", "other"}, {"other", "c"}} {
		rejected := message(wire.Call, "/unknown", 1)
		expect(t, s, id, rejected, wire.Rejected)
		expect(t, s, id, b, wire.Busy)
		expect(t, s, id, requestRef(t, wire.Seal, b), wire.Sealed)
		expect(t, s, id, requestRef(t, wire.Check, rejected), wire.Rejected)
	}
}

func TestReceiptLimitsUpgradeAndExpire(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	opts := defaults()
	s := openTest(t, path, opts)
	a := message(wire.Delete, "/data", 1)
	b := message(wire.Put, "/data", 2)
	c := message(wire.Put, "/data", 3)
	d := message(wire.Put, "/data", 4)
	expect(t, s, alice, a, wire.Missing)
	expect(t, s, alice, requestRef(t, wire.Seal, b), wire.Sealed)
	if err := s.db.View(func(tx *bolt.Tx) error {
		if tx.Bucket(receiptUsage) != nil {
			return errors.New("default store created quota bucket")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	reopen := func(o Options) {
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		s = openTest(t, path, o)
	}
	now := int64(base)
	opts.Now = func() time.Time { return time.UnixMilli(now) }
	opts.MaxReceiptsPerPrincipal, opts.MaxSealsPerPrincipal = 1, 1
	reopen(opts)
	expect(t, s, alice, a, wire.Missing)
	expect(t, s, alice, b, wire.Sealed)
	expect(t, s, alice, c, wire.Busy)
	expect(t, s, alice, requestRef(t, wire.Seal, c), wire.Busy)
	reopen(defaults())
	expect(t, s, alice, c, wire.Stored)
	opts.MaxReceiptsPerPrincipal = 2
	reopen(opts)
	expect(t, s, alice, d, wire.Busy)
	now += keepMS
	binary.BigEndian.PutUint64(d.Fields[wire.Op], uint64(now))
	expect(t, s, alice, d, wire.Stored)
	e := message(wire.Put, "/data", 5)
	binary.BigEndian.PutUint64(e.Fields[wire.Op], uint64(now))
	expect(t, s, alice, requestRef(t, wire.Seal, e), wire.Sealed)
	expect(t, s, alice, a, wire.Expired)
	// 不启用配额时回收的旧记录，重启后不能留下虚占名额。
	unlimited := opts
	unlimited.MaxReceiptsPerPrincipal, unlimited.MaxSealsPerPrincipal = 0, 0
	reopen(unlimited)
	now += keepMS
	expect(t, s, alice, requestRef(t, wire.Check, e), wire.Expired)
	reopen(opts)
	binary.BigEndian.PutUint64(e.Fields[wire.Op], uint64(now))
	expect(t, s, alice, requestRef(t, wire.Seal, e), wire.Sealed)
}

func TestReceiptLimitsRollback(t *testing.T) {
	opts := defaults()
	opts.MaxReceiptsPerPrincipal = 1
	opts.GroupCommit = true
	s := openTest(t, filepath.Join(t.TempDir(), "rollback.db"), opts)
	a := message(wire.Call, "/jobs", 1)
	b := message(wire.Call, "/jobs", 2)
	// 第二条封存写入失败时，第一条的业务、配额与回执必须一起回滚。
	key := append(b.Fields[wire.Op], resourceKey(alice, []byte(alice.Principal))...)
	if err := s.db.Update(func(tx *bolt.Tx) error {
		_, err := tx.Bucket(receipts).CreateBucket(key)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, res := range queueWrites(t, s, nil, a, requestRef(t, wire.Seal, b)) {
		if res.Code != wire.Unavailable {
			t.Fatalf("uncommitted result %s", res.Code)
		}
	}
	expect(t, s, alice, requestRef(t, wire.Check, a), wire.Unseen)
	expect(t, s, alice, message(wire.Read, "/jobs/1", 0), wire.Missing)
	expect(t, s, alice, a, wire.Result)
}

func TestReceiptRecoveryReserve(t *testing.T) {
	opts := defaults()
	opts.MaxDBBytes = 1 << 20
	opts.RecoveryReserveBytes = opts.MaxDBBytes - 1
	s := openTest(t, filepath.Join(t.TempDir(), "reserve.db"), opts)
	m := message(wire.Put, "/data", 1)
	expect(t, s, alice, m, wire.Busy)
	expect(t, s, alice, message(wire.Read, "/data", 0), wire.Missing)
	expect(t, s, alice, requestRef(t, wire.Check, m), wire.Unseen)
	expect(t, s, alice, requestRef(t, wire.Seal, m), wire.Sealed)
	s.opts.MaxDBBytes, s.opts.RecoveryReserveBytes = 2, 1
	expect(t, s, alice, m, wire.Sealed)
	expect(t, s, alice, requestRef(t, wire.Check, m), wire.Sealed)
	n := message(wire.Put, "/data", 2)
	expect(t, s, alice, requestRef(t, wire.Seal, n), wire.Busy)
	expect(t, s, alice, requestRef(t, wire.Check, n), wire.Unseen)
}

func TestReceiptReserveInvalid(t *testing.T) {
	path := filepath.Join(t.TempDir(), "invalid.db")
	for _, test := range []struct{ limit, reserve int64 }{{0, 1}, {10, -1}, {10, 10}, {10, 11}} {
		opts := defaults()
		opts.MaxDBBytes, opts.RecoveryReserveBytes = test.limit, test.reserve
		if s, err := Open(path, opts); err == nil {
			_ = s.Close()
			t.Fatalf("accepted invalid database reserve %v", test)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("invalid settings should not create a database")
		}
	}
}

func TestReceiptRecoveryQueue(t *testing.T) {
	opts := defaults()
	opts.GroupCommit = true
	opts.MaxSealsPerPrincipal = 1
	s := openTest(t, filepath.Join(t.TempDir(), "queue.db"), opts)
	m := message(wire.Put, "/first", 1)
	n := message(wire.Put, "/second", 2)
	queue := make([]wire.Message, maxQueued-recoverySlots)
	for i := range queue {
		queue[i] = m
	}
	check := requestRef(t, wire.Check, m)
	seal := requestRef(t, wire.Seal, n)
	queue = append(queue, check, seal)
	replies := queueWrites(t, s, func() {
		received := make(chan wire.Code, 1)
		go func() { received <- s.Handle(alice, n).Code }()
		select {
		case got := <-received:
			if got != wire.Busy {
				t.Fatalf("ordinary request got %s, want BUSY", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("ordinary request used a reserved queue slot")
		}
	}, queue...)
	if replies[len(queue)-2].Code != wire.Stored || replies[len(queue)-1].Code != wire.Sealed {
		t.Fatal("recovery failed in a saturated queue")
	}
}
