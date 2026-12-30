package tern

import (
	"context"
	"testing"

	"github.com/Xiaoxusheng/ternseal/wire"
)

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
	local, ok, err := j.Result(id)
	if err != nil || !ok || local.Code != wire.Result {
		t.Fatal("original result overwritten")
	}
}
