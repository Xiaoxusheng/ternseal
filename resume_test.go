package tern

import (
	"context"
	"encoding/binary"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
)

func TestResumeStopDuringCheck(t *testing.T) {
	n := lab(t)
	j := n.journal(t)
	var calls, seals atomic.Int32
	n.start(t, func(_ context.Context, req, m wire.Message) wire.Message {
		switch req.Code {
		case wire.Check:
			if m.Code != wire.Unseen {
				t.Errorf("unexpected CHECK %s", m.Code)
			}
			// CHECK 还没回到客户端，用户已要求停止。
			if err := j.Stop(ticket(req)); err != nil {
				t.Error(err)
			}
		case wire.Call:
			calls.Add(1)
		case wire.Seal:
			seals.Add(1)
		}
		return m
	})
	c := n.client(t)
	id, err := j.Prepare(c, job(t))
	if err != nil {
		t.Fatal(err)
	}
	m, err := j.Resume(n.ctx, c, id)
	expect(t, m, err, wire.Sealed)
	if calls.Load() != 0 || seals.Load() != 1 {
		t.Fatal("resend after stop", calls.Load(), seals.Load())
	}
}

func TestResumeReview(t *testing.T) {
	for _, code := range []wire.Code{wire.Denied, wire.Conflict, wire.Expired} {
		t.Run(code.String(), func(t *testing.T) {
			n := lab(t)
			var requests atomic.Int32
			n.start(t, func(_ context.Context, req, m wire.Message) wire.Message {
				requests.Add(1)
				if req.Code == wire.Check {
					return wire.Message{Code: code}
				}
				return m
			})
			c, j := n.client(t), n.journal(t)
			id, _, err := j.PrepareOnce(c, "step", job(t))
			if err != nil {
				t.Fatal(err)
			}
			m, err := j.Resume(n.ctx, c, id)
			expect(t, m, err, code)
			if err := j.Close(); err != nil {
				t.Fatal(err)
			}
			j = n.journal(t)
			if _, _, err := j.Invoke(n.ctx, c, "step", job(t)); !errors.Is(err, ErrReview) {
				t.Fatal("automatic review bypass", err)
			}
			if _, err := j.Send(n.ctx, c, id); err == nil || requests.Load() != 1 {
				t.Fatal("sent after review")
			}
		})
	}
}

func TestExpiredWriteAllowsCheckOnlyOrSeal(t *testing.T) {
	n := lab(t)
	n.start(t, nil)
	j, c := n.journal(t), n.client(t)
	req := job(t)
	binary.BigEndian.PutUint64(req.Fields[wire.Op], uint64(time.Now().Add(-6*time.Minute).UnixMilli()))
	id, m, err := j.Invoke(n.ctx, c, "old", req)
	expect(t, m, err, wire.Expired)
	if _, err := j.Resume(n.ctx, c, id); !errors.Is(err, ErrReview) {
		t.Fatal("automatic resume of expired request", err)
	}
	m, err = j.Check(n.ctx, c, id)
	expect(t, m, err, wire.Unseen)
	m, err = j.Seal(n.ctx, c, id)
	expect(t, m, err, wire.Sealed)
	m, err = j.Resume(n.ctx, c, id)
	expect(t, m, err, wire.Sealed)
}

func TestResumeTransientErrors(t *testing.T) {
	n := lab(t)
	var calls, checks atomic.Int32
	n.start(t, func(_ context.Context, req, m wire.Message) wire.Message {
		switch req.Code {
		case wire.Call:
			calls.Add(1)
			return wire.Message{Code: wire.Unavailable}
		case wire.Check:
			if checks.Add(1) == 1 {
				return wire.Message{Code: wire.Busy}
			}
		}
		return m
	})
	j, c := n.journal(t), n.client(t)
	_, m, err := j.Invoke(n.ctx, c, "step", job(t))
	expect(t, m, err, wire.Result)
	if calls.Load() != 1 || checks.Load() != 2 {
		t.Fatal("expected CALL, CHECK, CHECK", calls.Load(), checks.Load())
	}
}

func TestResumeBounded(t *testing.T) {
	n := lab(t)
	var checks atomic.Int32
	n.start(t, func(_ context.Context, req, m wire.Message) wire.Message {
		if req.Code != wire.Check {
			t.Errorf("unexpected %s", req.Code)
		}
		checks.Add(1)
		return wire.Message{Code: wire.Busy}
	})
	j, c := n.journal(t), n.client(t)
	id, err := j.Prepare(c, job(t))
	if err != nil {
		t.Fatal(err)
	}
	m, err := j.Resume(n.ctx, c, id)
	expect(t, m, err, wire.Busy)
	items, err := j.List()
	if err != nil || len(items) != 1 || items[0].State != "PENDING" || checks.Load() != 5 {
		t.Fatal("retry budget or lost state", checks.Load(), items, err)
	}
}
