package tern

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/Xiaoxusheng/ternseal/wire"
)

// 名称和主体文本相同也不能跨信任域借用已有票号。
func TestJournalIsolation(t *testing.T) {
	a, b := lab(t), lab(t)
	a.start(t, nil)
	var calls atomic.Int32
	b.start(t, func(_ context.Context, _, resp wire.Message) wire.Message {
		calls.Add(1)
		return resp
	})
	ca, cb := a.client(t), b.client(t)
	j := a.journal(t)
	req := job(t)
	id, err := j.Prepare(ca, req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.Prepare(cb, req); err == nil {
		t.Fatal("same ticket rebound to different peer")
	}
	other, err := OpenJournal(filepath.Join(a.dir, "unrelated.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.Send(a.ctx, ca, id); err == nil {
		t.Fatal("unknown ticket accepted")
	}
	for _, attempt := range []func(context.Context, *Client, string) (wire.Message, error){j.Send, j.Check, j.Seal} {
		if _, err := attempt(b.ctx, cb, id); err == nil {
			t.Fatal("accepted wrong endpoint")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("sent request across trust domains")
	}
	r, err := j.Send(a.ctx, ca, id)
	expect(t, r, err, wire.Result)
	r, err = cb.Read(b.ctx, "/jobs/1")
	expect(t, r, err, wire.Missing)
	if calls.Load() != 1 {
		t.Fatal("control read not observed")
	}
}
