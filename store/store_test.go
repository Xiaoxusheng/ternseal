package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
	bolt "go.etcd.io/bbolt"
)

const base = 1_700_000_000_000

var alice = Identity{"ab", "c"}

func defaults() Options {
	return Options{
		Service:   "tests",
		Now:       func() time.Time { return time.UnixMilli(base) },
		Authorize: func(Identity, wire.Message) bool { return true },
	}
}

func openTest(t *testing.T, path string, opts Options) *Store {
	t.Helper()
	db, err := Open(path, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	return db
}

func newTest(t *testing.T) *Store {
	t.Helper()
	return openTest(t, filepath.Join(t.TempDir(), "main.db"), defaults())
}

func message(method wire.Code, path string, n uint64) wire.Message {
	m := wire.Message{Code: method, Fields: map[byte][]byte{wire.Target: []byte(path)}}
	if method != wire.Read {
		op := make([]byte, 24)
		binary.BigEndian.PutUint64(op, base)
		binary.BigEndian.PutUint64(op[16:], n)
		m.Fields[wire.Op] = op
	}
	if method == wire.Call || method == wire.Put {
		m.Fields[wire.Format] = []byte{3}
		m.Body = []byte("{\"n\":1}")
	}
	return m
}

func requestRef(t *testing.T, method wire.Code, m wire.Message) wire.Message {
	t.Helper()
	raw, err := wire.Encode(m)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return wire.Message{Code: method, Fields: map[byte][]byte{
		wire.Target: m.Fields[wire.Target], wire.Op: m.Fields[wire.Op],
		wire.Ref: append(binary.BigEndian.AppendUint16(nil, uint16(m.Code)), sum[:]...),
	}}
}

func expect(t *testing.T, s *Store, id Identity, m wire.Message, want wire.Code) wire.Message {
	t.Helper()
	resp := s.Handle(id, m)
	if resp.Code != want {
		t.Fatalf("%s %s got %s, want %s", m.Code, m.Fields[wire.Target], resp.Code, want)
	}
	return resp
}

func TestPersistReplay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	db := openTest(t, path, defaults())
	m := message(wire.Put, "/data", 1)
	m.Fields[wire.Match] = make([]byte, 16)
	m.Fields[0x80] = []byte("tag")
	first := expect(t, db, alice, m, wire.Stored)
	next := message(wire.Put, "/data", 2)
	next.Body = []byte("null")
	second := expect(t, db, alice, next, wire.Stored)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = openTest(t, path, defaults())
	for _, req := range []wire.Message{m, requestRef(t, wire.Check, m), requestRef(t, wire.Seal, m)} {
		got := expect(t, db, alice, req, wire.Stored)
		if !bytes.Equal(got.Fields[wire.Version], first.Fields[wire.Version]) {
			t.Fatal("original version changed")
		}
	}
	current := expect(t, db, alice, message(wire.Read, "/data", 0), wire.Value)
	if !bytes.Equal(current.Body, next.Body) || !bytes.Equal(current.Fields[wire.Version], second.Fields[wire.Version]) {
		t.Fatal("replay changed current resource")
	}
	for _, change := range []func(*wire.Message){
		func(m *wire.Message) { m.Fields[wire.Target] = []byte("/else") },
		func(m *wire.Message) { m.Fields[0x80] = []byte("different") },
		func(m *wire.Message) { m.Body = []byte(" {\"n\":1}") },
		func(m *wire.Message) { m.Code = wire.Call; delete(m.Fields, wire.Match) },
	} {
		raw, _ := wire.Encode(m)
		other, err := wire.Decode(raw)
		if err != nil {
			t.Fatal(err)
		}
		change(&other)
		expect(t, db, alice, other, wire.Conflict)
		expect(t, db, alice, requestRef(t, wire.Check, other), wire.Conflict)
		expect(t, db, alice, requestRef(t, wire.Seal, other), wire.Conflict)
	}
}

func TestVersionsAndRefusals(t *testing.T) {
	db := newTest(t)
	del := message(wire.Delete, "/x", 1)
	expect(t, db, alice, del, wire.Missing)
	put := message(wire.Put, "/x", 2)
	v := expect(t, db, alice, put, wire.Stored).Fields[wire.Version]
	expect(t, db, alice, del, wire.Missing)
	expect(t, db, alice, requestRef(t, wire.Check, del), wire.Missing)
	create := message(wire.Put, "/x", 3)
	create.Fields[wire.Match] = make([]byte, 16)
	expect(t, db, alice, create, wire.Stale)
	remove := message(wire.Delete, "/x", 4)
	remove.Fields[wire.Match] = v
	expect(t, db, alice, remove, wire.Removed)
	expect(t, db, alice, create, wire.Stale)
	expect(t, db, alice, message(wire.Read, "/x", 0), wire.Missing)
	fresh := expect(t, db, alice, message(wire.Put, "/x", 5), wire.Stored).Fields[wire.Version]
	if bytes.Equal(v, fresh) {
		t.Fatal("version reused")
	}
	wrong := message(wire.Delete, "/x", 6)
	wrong.Fields[wire.Match] = v
	expect(t, db, alice, wrong, wire.Stale)
	both := message(wire.Put, "/jobs/1", 7)
	both.Fields[wire.Match] = v
	expect(t, db, alice, both, wire.Stale)
	expect(t, db, alice, message(wire.Put, "/jobs/1", 8), wire.Rejected)
	expect(t, db, alice, message(wire.Call, "/unknown", 9), wire.Rejected)
	invalid := message(wire.Call, "/jobs", 10)
	invalid.Body = []byte("[]")
	expect(t, db, alice, invalid, wire.Rejected)
	expect(t, db, alice, requestRef(t, wire.Check, invalid), wire.Rejected)
	call := message(wire.Call, "/jobs", 11)
	created := expect(t, db, alice, call, wire.Result)
	if string(created.Body) != "{\"job\":1}" {
		t.Fatal("bad job number")
	}
	expect(t, db, alice, both, wire.Stale)
	expect(t, db, alice, message(wire.Delete, "/jobs/1", 12), wire.Rejected)
	job := expect(t, db, alice, message(wire.Read, "/jobs/1", 0), wire.Value)
	if !bytes.Equal(job.Body, call.Body) {
		t.Fatal("task payload changed")
	}
}

func TestConcurrentSingleCommit(t *testing.T) {
	db := newTest(t)
	m := message(wire.Call, "/jobs", 1)
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			resp := db.Handle(alice, m)
			if resp.Code != wire.Result || string(resp.Body) != "{\"job\":1}" {
				t.Errorf("got %s %s", resp.Code, resp.Body)
			}
		})
	}
	wg.Wait()
	expect(t, db, alice, message(wire.Read, "/jobs/2", 0), wire.Missing)
	expect(t, db, alice, requestRef(t, wire.Seal, m), wire.Result)
	v := expect(t, db, alice, message(wire.Put, "/x", 2), wire.Stored).Fields[wire.Version]
	var count atomic.Int32
	for n := range 20 {
		wg.Go(func() {
			p := message(wire.Put, "/x", uint64(n)+3)
			p.Fields[wire.Match] = v
			switch db.Handle(alice, p).Code {
			case wire.Stored:
				count.Add(1)
			case wire.Stale:
			default:
				t.Error("unexpected CAS response")
			}
		})
	}
	wg.Wait()
	if count.Load() != 1 {
		t.Fatalf("CAS writes %d", count.Load())
	}
}

func TestSeal(t *testing.T) {
	db := newTest(t)
	req := message(wire.Call, "/jobs", 1)
	check := requestRef(t, wire.Check, req)
	seal := requestRef(t, wire.Seal, req)
	expect(t, db, alice, check, wire.Unseen)
	expect(t, db, alice, seal, wire.Sealed)
	expect(t, db, alice, req, wire.Sealed)
	expect(t, db, alice, check, wire.Sealed)
	expect(t, db, alice, message(wire.Read, "/jobs/1", 0), wire.Missing)
	expect(t, db, alice, message(wire.Put, "/different", 1), wire.Conflict)

	for i := range 12 {
		req := message(wire.Put, "/r", uint64(i)+10)
		seal := requestRef(t, wire.Seal, req)
		done := make(chan wire.Message)
		go func() { done <- db.Handle(alice, req) }()
		resp := db.Handle(alice, seal)
		original := <-done
		if resp.Code != original.Code || (resp.Code != wire.Stored && resp.Code != wire.Sealed) {
			t.Fatalf("write=%s seal=%s", original.Code, resp.Code)
		}
	}
}

func TestAuthorizationAndScopes(t *testing.T) {
	opts := defaults()
	opts.Authorize = nil
	path := filepath.Join(t.TempDir(), "store.db")
	db := openTest(t, path, opts)
	m := message(wire.Call, "/jobs", 1)
	expect(t, db, alice, m, wire.Denied)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	var revoked atomic.Bool
	opts.Authorize = func(Identity, wire.Message) bool { return !revoked.Load() }
	db = openTest(t, path, opts)
	expect(t, db, Identity{}, m, wire.Denied)
	expect(t, db, alice, m, wire.Result)
	check := requestRef(t, wire.Check, m)
	otherTenant, otherPrincipal := Identity{"a", "bc"}, Identity{"ab", "other"}
	for _, who := range []Identity{otherTenant, otherPrincipal} {
		expect(t, db, who, check, wire.Unseen)
	}
	expect(t, db, otherTenant, message(wire.Read, "/jobs/1", 0), wire.Missing)
	expect(t, db, otherPrincipal, message(wire.Read, "/jobs/1", 0), wire.Value)
	expect(t, db, otherPrincipal, m, wire.Result)
	expect(t, db, otherPrincipal, message(wire.Read, "/jobs/2", 0), wire.Value)
	expect(t, db, otherTenant, m, wire.Result)
	expect(t, db, otherTenant, message(wire.Read, "/jobs/2", 0), wire.Missing)
	revoked.Store(true)
	expect(t, db, alice, m, wire.Denied)
	expect(t, db, alice, check, wire.Denied)
	expect(t, db, alice, requestRef(t, wire.Seal, m), wire.Denied)
	expect(t, db, alice, message(wire.Put, "/x", 1), wire.Denied)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if unexpected, err := Open(path, Options{Service: "wrong"}); err == nil {
		_ = unexpected.Close()
		t.Fatal("service changed")
	}
}

func TestReauthorizeAfterLock(t *testing.T) {
	opts := defaults()
	var checks atomic.Int32
	opts.Authorize = func(Identity, wire.Message) bool { return checks.Add(1) == 1 }
	db := openTest(t, filepath.Join(t.TempDir(), "db"), opts)
	expect(t, db, alice, message(wire.Put, "/x", 1), wire.Denied)
}

func TestMissingReceiptBucket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	db := openTest(t, path, defaults())
	expect(t, db, alice, message(wire.Call, "/jobs", 1), wire.Result)
	if err := db.db.Update(func(tx *bolt.Tx) error { return tx.DeleteBucket(receipts) }); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if lost, err := Open(path, defaults()); err == nil {
		_ = lost.Close()
		t.Fatal("accepted database without receipts")
	}
}
