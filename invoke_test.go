package tern

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
	bolt "go.etcd.io/bbolt"
)

func TestInvokeLostReply(t *testing.T) {
	for _, mode := range []string{"redial", "restart", "silent"} {
		t.Run(mode, func(t *testing.T) {
			n := lab(t)
			var calls, checks atomic.Int32
			committed := make(chan struct{})
			release := make(chan struct{})
			hook := func(ctx context.Context, req, res wire.Message) wire.Message {
				switch req.Code {
				case wire.Call:
					if calls.Add(1) == 1 {
						close(committed)
						select {
						case <-ctx.Done():
						case <-release:
						}
					}
				case wire.Check:
					checks.Add(1)
				}
				return res
			}
			stop := n.start(t, hook)
			defer close(release)
			c, j := n.client(t), n.journal(t)
			ctx, cancel := context.WithTimeout(n.ctx, 3*time.Second)
			defer cancel()
			req := job(t)
			const key = "run-42/tool-7"
			var id string
			var res wire.Message
			var err error
			done := make(chan struct{})
			go func() {
				defer close(done)
				id, res, err = j.Invoke(ctx, c, key, req)
			}()
			select {
			case <-committed:
			case <-n.ctx.Done():
				t.Fatal(n.ctx.Err())
			}
			// 在服务端持久提交与发送响应之间中断 QUIC，或保持连接静默。
			if mode == "restart" {
				cancel()
			}
			if mode != "silent" {
				c.conn.CloseWithError(internalError, "test connection loss")
			}
			<-done
			if id != ticket(req) {
				t.Fatal("lost ticket", id, err)
			}
			if mode == "restart" {
				if !errors.Is(err, context.Canceled) {
					t.Fatal("unexpected cancellation result", err)
				}
				stop()
				if err := j.Close(); err != nil {
					t.Fatal(err)
				}
				n.start(t, hook)
				c, j = n.client(t), n.journal(t)
				// 工作流未保存票号，重建请求中的 Op 也不同。
				id, res, err = j.Invoke(n.ctx, c, key, job(t))
			}
			expect(t, res, err, wire.Result)
			if id != ticket(req) || string(res.Body) != "{\"job\":1}" || calls.Load() != 1 || checks.Load() != 1 {
				t.Fatal("wrong recovery", id, string(res.Body), calls.Load(), checks.Load())
			}
			next, m, err := j.Invoke(n.ctx, c, key, job(t))
			expect(t, m, err, wire.Result)
			if next != id || !bytes.Equal(m.Body, res.Body) || calls.Load() != 1 || checks.Load() != 1 {
				t.Fatal("local replay sent a request or changed result")
			}
		})
	}
}

func TestConcurrentAgentStep(t *testing.T) {
	n := lab(t)
	n.start(t, nil)
	c, j := n.client(t), n.journal(t)
	const workers = 24
	var ids [workers]string
	var wg sync.WaitGroup
	for i := range workers {
		req := job(t)
		wg.Go(func() {
			id, m, err := j.Invoke(n.ctx, c, "workflow/step", req)
			if err != nil || m.Code != wire.Result || string(m.Body) != "{\"job\":1}" {
				t.Errorf("invoke %d: %s %s %v", i, m.Code, m.Body, err)
			}
			ids[i] = id
		})
	}
	wg.Wait()
	for _, id := range ids {
		if id == "" || id != ids[0] {
			t.Fatal("step bound multiple times", ids)
		}
	}
	items, err := j.List()
	if err != nil || len(items) != 1 || items[0].State != "DONE/RESULT" {
		t.Fatal(items, err)
	}
	m, err := c.Read(n.ctx, "/jobs/2")
	expect(t, m, err, wire.Missing)
}

func TestStepBinding(t *testing.T) {
	n := lab(t)
	n.start(t, nil)
	c, j := n.client(t), n.journal(t)
	const key = "run.7/step.4"
	for _, invalid := range []string{"", " a", "a\x00b", "\xff", strings.Repeat("a", 257)} {
		if _, _, err := j.PrepareOnce(c, invalid, job(t)); err == nil {
			t.Fatal("invalid step key accepted")
		}
	}
	original := job(t)
	original.Fields[0x80] = []byte("a")
	id, fresh, err := j.PrepareOnce(c, key, original)
	if err != nil || !fresh || id != ticket(original) {
		t.Fatal(id, fresh, err)
	}
	conflict := func(c *Client, key string, req wire.Message) {
		t.Helper()
		if id, fresh, err := j.PrepareOnce(c, key, req); id != "" || fresh || !errors.Is(err, ErrStepConflict) {
			t.Fatal("expected local step conflict", id, fresh, err)
		}
	}
	conflict(c, "another", original)
	conflict(c, key, job(t))
	changed := job(t)
	changed.Fields[0x80] = []byte("b")
	conflict(c, key, changed)
	changed.Fields[0x80] = []byte("a")
	changed.Body = append(changed.Body, ' ')
	conflict(c, key, changed)
	other := lab(t)
	other.start(t, nil)
	foreign := other.client(t)
	conflict(foreign, key, original)
	if _, err := j.Resume(n.ctx, foreign, id); err == nil {
		t.Fatal("wrong identity resumed a step")
	}
	m, err := j.Resume(n.ctx, c, id)
	expect(t, m, err, wire.Result)
	if _, err := j.Resume(n.ctx, foreign, id); err == nil {
		t.Fatal("wrong identity read a cached result")
	}
	if err := j.db.Update(func(tx *bolt.Tx) error { return tx.DeleteBucket(stepKeys) }); err != nil {
		t.Fatal(err)
	}
	if _, _, err := j.Invoke(n.ctx, c, key, job(t)); err == nil {
		t.Fatal("lost index silently recreated")
	}
}
