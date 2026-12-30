package tern

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
	bolt "go.etcd.io/bbolt"
)

func TestJournalOptions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.db")
	if j, err := OpenJournalWithOptions(path, JournalOptions{MaxBatchDelay: -time.Millisecond}); err == nil {
		j.Close()
		t.Fatal("negative delay accepted")
	}
	j, err := OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if j.db.MaxBatchDelay != time.Millisecond || j.db.MaxBatchSize != 16 || j.db.NoSync {
		t.Fatal("unexpected journal defaults")
	}
}

func TestJournalSyncBoundaries(t *testing.T) {
	n := lab(t)
	n.start(t, nil)
	c, j := n.client(t), n.journalWithOptions(t, JournalOptions{MaxBatchDelay: 12 * time.Millisecond})
	if j.db.MaxBatchDelay != 12*time.Millisecond || j.db.NoSync {
		t.Fatal("unexpected custom journal settings")
	}
	lastCommit := func() int {
		t.Helper()
		var id int
		if err := j.db.View(func(tx *bolt.Tx) error {
			id = tx.ID()
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	start := lastCommit()
	id, err := j.Prepare(c, job(t))
	if err != nil || lastCommit() != start+1 {
		t.Fatal("intent must be committed before send", err)
	}
	m, err := j.Check(n.ctx, c, id)
	expect(t, m, err, wire.Unseen)
	if lastCommit() != start+1 {
		t.Fatal("read-only check committed a transaction")
	}
	m, err = j.Send(n.ctx, c, id)
	expect(t, m, err, wire.Result)
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j = n.journal(t)
	if lastCommit() != start+2 {
		t.Fatal("expected only the intent and the final receipt to commit")
	}
	m, ok, err := j.Result(id)
	if !ok || err != nil || m.Code != wire.Result {
		t.Fatal("receipt lost on reopen", err)
	}
}

func TestOfflineStopAndReview(t *testing.T) {
	n := lab(t)
	n.start(t, func(_ context.Context, req, m wire.Message) wire.Message {
		if req.Code == wire.Check {
			return wire.Message{Code: wire.Expired}
		}
		return m
	})
	c, j := n.client(t), n.journal(t)
	id, err := j.Prepare(c, job(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, e := j.Result(id); ok || e != nil {
		t.Fatal("pending operation has result", e)
	}
	if err = j.Stop(id); err != nil {
		t.Fatal(err)
	}
	if _, e := j.Send(n.ctx, c, id); e == nil {
		t.Fatal("send after stop")
	}
	res, e := j.Check(n.ctx, c, id)
	expect(t, res, e, wire.Expired)
	items, err := j.List()
	if err != nil || len(items) != 1 || items[0].State != "REVIEW" {
		t.Fatal(items, err)
	}
	if _, e = j.Send(n.ctx, c, id); e == nil {
		t.Fatal("send after expiry")
	}
}

func TestJournalRefusesInconsistentFinal(t *testing.T) {
	n := lab(t)
	n.start(t, func(_ context.Context, req, m wire.Message) wire.Message {
		if req.Code == wire.Check {
			return wire.Message{Code: wire.Sealed}
		}
		return m
	})
	c, j := n.client(t), n.journal(t)
	id, err := j.Prepare(c, job(t))
	if err != nil {
		t.Fatal(err)
	}
	m, err := j.Send(n.ctx, c, id)
	expect(t, m, err, wire.Result)
	if _, err = j.Check(n.ctx, c, id); err == nil {
		t.Fatal("accepted contradictory final status")
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j = n.journal(t)
	if _, err = j.Resume(n.ctx, c, id); !errors.Is(err, ErrReview) {
		t.Fatal("automatic recovery ignored inconsistent receipts", err)
	}
	local, ok, err := j.Result(id)
	if err != nil || !ok || local.Code != wire.Result {
		t.Fatal("original result overwritten")
	}
}
