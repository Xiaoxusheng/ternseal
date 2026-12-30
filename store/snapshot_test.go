package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
)

func TestRestoreSnapshot(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	opts := defaults()
	opts.GroupCommit = true
	s := openTest(t, path("source.db"), opts)
	first := message(wire.Put, "/cfg", 1)
	old := expect(t, s, alice, first, wire.Stored)
	if _, err := s.Backup(path("old.db")); err != nil {
		t.Fatal(err)
	}

	second := message(wire.Put, "/cfg", 2)
	second.Body = []byte(`{"n":2}`)
	latest := expect(t, s, alice, second, wire.Stored)
	job := message(wire.Call, "/jobs", 3)
	stopped := message(wire.Call, "/jobs", 4)
	expect(t, s, alice, job, wire.Result)
	expect(t, s, alice, requestRef(t, wire.Seal, stopped), wire.Sealed)
	anchor, err := s.Backup(path("fresh.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Backup(path("fresh.db")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("overwrote backup: %v", err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}

	dst := path("restored.db")
	reject := func(name string, record SnapshotRecord) {
		t.Helper()
		if err := RestoreSnapshot(path(name), dst, record); !errors.Is(err, errHistory) {
			t.Fatalf("restore %s should refuse inconsistent history: %v", name, err)
		}
		if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected target: %v", err)
		}
	}
	reject("old.db", anchor)
	reject("fresh.db", SnapshotRecord{})
	wrong := anchor
	wrong.Service = "different"
	reject("fresh.db", wrong)
	wrong = anchor
	wrong.TxID++
	reject("fresh.db", wrong)
	data, err := os.ReadFile(path("fresh.db"))
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 1
	if err = os.WriteFile(path("bad.db"), data, 0600); err != nil {
		t.Fatal(err)
	}
	reject("bad.db", anchor)
	if err = os.Truncate(path("bad.db"), int64(len(data)/2)); err != nil {
		t.Fatal(err)
	}
	reject("bad.db", anchor)

	if err = RestoreSnapshot(path("fresh.db"), dst, anchor); err != nil {
		t.Fatal(err)
	}
	if err = RestoreSnapshot(path("fresh.db"), dst, anchor); !errors.Is(err, os.ErrExist) {
		t.Fatalf("overwrote restore target: %v", err)
	}
	if tmp, err := filepath.Glob(path(".tern-snapshot-*")); err != nil || len(tmp) > 0 {
		t.Fatalf("stale staging files %v: %v", tmp, err)
	}
	now := int64(base - 1)
	opts.Now = func() time.Time { return time.UnixMilli(now) }
	restored := openTest(t, dst, opts)
	expect(t, restored, alice, job, wire.Unavailable)
	now = base
	for _, op := range []wire.Message{first, requestRef(t, wire.Check, first)} {
		replay := expect(t, restored, alice, op, wire.Stored)
		if !bytes.Equal(old.Fields[wire.Version], replay.Fields[wire.Version]) {
			t.Fatal("changed original receipt")
		}
	}
	cfg := expect(t, restored, alice, message(wire.Read, "/cfg", 0), wire.Value)
	if !bytes.Equal(cfg.Body, second.Body) || !bytes.Equal(cfg.Fields[wire.Version], latest.Fields[wire.Version]) {
		t.Fatal("replay replaced later version")
	}
	for _, op := range []wire.Message{job, requestRef(t, wire.Check, job)} {
		if got := expect(t, restored, alice, op, wire.Result); string(got.Body) != `{"job":1}` {
			t.Fatal("wrong job after reopen")
		}
	}
	expect(t, restored, alice, stopped, wire.Sealed)
	expect(t, restored, alice, message(wire.Read, "/jobs/2", 0), wire.Missing)
	if got := expect(t, restored, alice, message(wire.Call, "/jobs", 5), wire.Result); string(got.Body) != `{"job":2}` {
		t.Fatal("job counter not restored")
	}
	t.Logf("verified snapshot tx=%d size=%d, original receipt, current version, seal, clock and counter", anchor.TxID, anchor.Bytes)
}
