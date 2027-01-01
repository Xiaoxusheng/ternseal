package tern

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/internal/clusterpki"
	"github.com/Xiaoxusheng/ternseal/store"
	"github.com/Xiaoxusheng/ternseal/wire"
)

// 用三张不同的入口证书和独立监听器模拟角色切换，共享一个 Store 固定提交边界。
// 选主与日志复制由 cluster 包另测。
type clientRing struct {
	ctx       context.Context
	tls       *tls.Config
	endpoints []string
	leader    atomic.Int32
	stop      [3]context.CancelFunc
	db        *store.Store
	journal   *Journal
}

func newClientRing(t *testing.T, hook func(*clientRing, int, context.Context, wire.Message) wire.Message) *clientRing {
	t.Helper()
	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(clusterpki.Generate(dir))
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	t.Cleanup(cancel)
	cfg, err := clusterpki.Client(filepath.Join(dir, "client"))
	must(err)
	db, err := store.Open(filepath.Join(dir, "shared.db"), store.Options{Service: "test", Authorize: func(store.Identity, wire.Message) bool { return true }})
	must(err)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	j, err := OpenJournal(filepath.Join(dir, "tickets.db"))
	must(err)
	t.Cleanup(func() {
		if err := j.Close(); err != nil {
			t.Error(err)
		}
	})
	ring := &clientRing{ctx: ctx, tls: cfg, db: db, journal: j}
	for i := range 3 {
		sc, err := clusterpki.Server(filepath.Join(dir, fmt.Sprintf("n%d", i+1)))
		must(err)
		srv, err := Listen("127.0.0.1:0", clusterpki.Host, sc, func(ctx context.Context, _ *x509.Certificate, req wire.Message) wire.Message {
			if int(ring.leader.Load()) != i {
				return wire.Message{Code: wire.Unavailable}
			}
			if hook != nil {
				return hook(ring, i, ctx, req)
			}
			return ring.handle(req)
		})
		must(err)
		ring.endpoints = append(ring.endpoints, srv.Addr().String())
		node, stop := context.WithCancel(ctx)
		ring.stop[i] = stop
		done := make(chan error, 1)
		go func() { done <- srv.Serve(node) }()
		t.Cleanup(func() {
			stop()
			if err := <-done; err != nil {
				t.Error(err)
			}
		})
	}
	return ring
}

func (r *clientRing) handle(req wire.Message) wire.Message {
	return r.db.Handle(store.Identity{Tenant: "test", Principal: clusterpki.ClientName}, req)
}

func (r *clientRing) connect(t *testing.T, addrs []string) *Client {
	t.Helper()
	c, err := DialCluster(r.ctx, addrs, r.tls)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestClusterLostCommitResponse(t *testing.T) {
	for _, op := range []string{"send", "invoke", "raw"} {
		t.Run(op, func(t *testing.T) {
			var calls, checks atomic.Int32
			ring := newClientRing(t, func(r *clientRing, i int, ctx context.Context, req wire.Message) wire.Message {
				resp := r.handle(req)
				switch req.Code {
				case wire.Call:
					calls.Add(1)
					if i == 0 {
						// 已经持久化，但在响应发出前终止旧主。
						r.leader.Store(1)
						r.stop[0]()
						<-ctx.Done()
					}
				case wire.Check:
					checks.Add(1)
				}
				return resp
			})
			c := ring.connect(t, ring.endpoints)
			req := job(t)
			var id string
			var got wire.Message
			var err error
			switch op {
			case "send":
				id, err = ring.journal.Prepare(c, req)
				if err == nil {
					got, err = ring.journal.Send(ring.ctx, c, id)
				}
			case "invoke":
				id, got, err = ring.journal.Invoke(ring.ctx, c, "step", req)
			default:
				got, err = c.RoundTrip(ring.ctx, req)
			}
			expect(t, got, err, wire.Result)
			if calls.Load() != 1 || checks.Load() != 1 {
				t.Fatalf("CALL=%d CHECK=%d", calls.Load(), checks.Load())
			}
			if id != "" {
				saved, ok, err := ring.journal.Result(id)
				if err != nil || !ok || !bytes.Equal(saved.Body, got.Body) {
					t.Fatal("missing recovered result", err)
				}
			}
			m, err := c.Read(ring.ctx, "/jobs/2")
			expect(t, m, err, wire.Missing)
		})
	}
}

func TestClusterStopAndReview(t *testing.T) {
	for _, stop := range []bool{true, false} {
		t.Run(fmt.Sprintf("stop=%t", stop), func(t *testing.T) {
			var calls, seals atomic.Int32
			r := newClientRing(t, func(r *clientRing, i int, _ context.Context, req wire.Message) wire.Message {
				switch req.Code {
				case wire.Call:
					calls.Add(1)
					if i == 0 {
						r.leader.Store(1)
						return wire.Message{Code: wire.Unavailable}
					}
				case wire.Check:
					if !stop {
						return wire.Message{Code: wire.Denied}
					}
					if err := r.journal.Stop(ticket(req)); err != nil {
						t.Error(err)
					}
				case wire.Seal:
					seals.Add(1)
				}
				return r.handle(req)
			})
			c := r.connect(t, r.endpoints)
			id, err := r.journal.Prepare(c, job(t))
			if err != nil {
				t.Fatal(err)
			}
			got, err := r.journal.Send(r.ctx, c, id)
			if stop {
				expect(t, got, err, wire.Sealed)
				if seals.Load() != 1 {
					t.Fatal("missing seal")
				}
			} else {
				expect(t, got, err, wire.Denied)
				if _, err := r.journal.Resume(r.ctx, c, id); !errors.Is(err, ErrReview) {
					t.Fatal(err)
				}
			}
			if calls.Load() != 1 {
				t.Fatal("replayed stopped or denied operation")
			}
		})
	}
}

func TestClusterScope(t *testing.T) {
	r := newClientRing(t, nil)
	original := slices.Clone(r.endpoints)
	c := r.connect(t, r.endpoints)
	if !slices.Equal(original, r.endpoints) {
		t.Fatal("mutated caller endpoints")
	}
	id, err := r.journal.Prepare(c, job(t))
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(original)
	r.leader.Store(2)
	next := r.connect(t, original)
	if next.scope != c.scope {
		t.Fatal("scope changed across reorder or node switch")
	}
	single, err := Dial(r.ctx, r.endpoints[2], r.tls)
	if err != nil {
		t.Fatal(err)
	}
	defer single.Close()
	altered := slices.Clone(r.endpoints)
	altered[0] = "127.0.0.1:9"
	outsider := r.connect(t, altered)
	for _, other := range []*Client{single, outsider} {
		if _, err := r.journal.Send(r.ctx, other, id); err == nil {
			t.Fatal("accepted a different trust scope")
		}
	}
	got, err := r.journal.Resume(r.ctx, next, id)
	expect(t, got, err, wire.Result)
}

func TestClusterConcurrentSwitch(t *testing.T) {
	r := newClientRing(t, nil)
	c := r.connect(t, r.endpoints)
	req := job(t)
	r.leader.Store(2)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			m, err := c.RoundTrip(r.ctx, req)
			if err != nil || m.Code != wire.Result || string(m.Body) != `{"job":1}` {
				t.Errorf("got %v %s %v", m.Code, m.Body, err)
			}
		})
	}
	wg.Wait()
	r.leader.Store(-1)
	ctx, cancel := context.WithTimeout(r.ctx, 120*time.Millisecond)
	defer cancel()
	if _, err := c.Read(ctx, "/"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	r.leader.Store(0)
	m, err := c.Read(r.ctx, "/jobs/1")
	expect(t, m, err, wire.Value)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(r.ctx, "/"); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}

func TestClusterRejectsBadEndpoints(t *testing.T) {
	n := lab(t)
	for _, bad := range [][]string{
		nil, {"127.0.0.1:1", "127.0.0.1:2"},
		{"[::1]:1", "[0:0:0:0:0:0:0:1]:1", "[::1]:2"},
		{"127.0.0.1:1", "127.0.0.1:2", "0.0.0.0:3"},
		{"127.0.0.1:1", "127.0.0.1:2", "127.0.0.1:0"},
	} {
		if c, err := DialCluster(n.ctx, bad, n.tls); err == nil {
			c.Close()
			t.Fatal("invalid cluster endpoints accepted")
		}
	}
}

func TestClusterUncommittedRetry(t *testing.T) {
	for _, raw := range []bool{true, false} {
		t.Run(fmt.Sprintf("raw=%t", raw), func(t *testing.T) {
			var checks, calls atomic.Int32
			req := job(t)
			original, err := wire.Encode(req)
			if err != nil {
				t.Fatal(err)
			}
			r := newClientRing(t, func(r *clientRing, i int, _ context.Context, m wire.Message) wire.Message {
				switch m.Code {
				case wire.Call:
					packet, err := wire.Encode(m)
					if err != nil || !bytes.Equal(packet, original) {
						t.Error("changed original request")
					}
					calls.Add(1)
					if i == 0 {
						r.leader.Store(1)
						return wire.Message{Code: wire.Unavailable}
					}
					if checks.Load() != 1 {
						t.Error("resent before checking receipt")
					}
				case wire.Check:
					checks.Add(1)
				}
				return r.handle(m)
			})
			c := r.connect(t, r.endpoints)
			var out wire.Message
			if raw {
				out, err = c.RoundTrip(r.ctx, req)
			} else {
				_, out, err = r.journal.Invoke(r.ctx, c, "pending", req)
			}
			expect(t, out, err, wire.Result)
			if calls.Load() != 2 || checks.Load() != 1 {
				t.Fatal("expected one retry and one receipt lookup")
			}
		})
	}
}

func TestWideAreaSlowProbe(t *testing.T) {
	var probes, writes atomic.Int32
	r := newClientRing(t, func(r *clientRing, _ int, ctx context.Context, m wire.Message) wire.Message {
		switch m.Code {
		case wire.Read:
			probes.Add(1)
			select {
			case <-ctx.Done():
				return wire.Message{Code: wire.Unavailable}
			case <-time.After(1300 * time.Millisecond):
			}
		case wire.Call:
			writes.Add(1)
		}
		return r.handle(m)
	})
	ctx, cancel := context.WithTimeout(r.ctx, 8*time.Second)
	defer cancel()
	c, err := DialClusterWithOptions(ctx, r.endpoints, r.tls, ClusterDialOptions{WideArea: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if probes.Load() < 2 || writes.Load() != 0 {
		t.Fatal("expected only probes during discovery")
	}
	got, err := c.RoundTrip(ctx, job(t))
	expect(t, got, err, wire.Result)
	if writes.Load() != 1 {
		t.Fatal("duplicate writes")
	}
	short, stop := context.WithTimeout(r.ctx, 100*time.Millisecond)
	defer stop()
	if other, err := DialClusterWithOptions(short, r.endpoints, r.tls, ClusterDialOptions{WideArea: true}); other != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("caller deadline lost: %v", err)
	}
}

func TestClusterProbeDenied(t *testing.T) {
	var denied atomic.Bool
	var writes atomic.Int32
	r := newClientRing(t, func(r *clientRing, i int, _ context.Context, m wire.Message) wire.Message {
		if m.Code == wire.Read && denied.Load() {
			return wire.Message{Code: wire.Denied}
		}
		if m.Code == wire.Call {
			writes.Add(1)
		}
		return r.handle(m)
	})
	c := r.connect(t, r.endpoints)
	denied.Store(true)
	r.leader.Store(1)
	id, m, err := r.journal.Invoke(r.ctx, c, "revoked", job(t))
	expect(t, m, err, wire.Denied)
	denied.Store(false)
	if _, err = r.journal.Resume(r.ctx, c, id); !errors.Is(err, ErrReview) {
		t.Fatal("resumed denied request", err)
	}
	if writes.Load() != 0 {
		t.Fatal("sent after denied probe")
	}
}
