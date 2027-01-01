package cluster

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	tern "github.com/Xiaoxusheng/ternseal"
	"github.com/Xiaoxusheng/ternseal/internal/clusterpki"
	"github.com/Xiaoxusheng/ternseal/wire"
	"github.com/hashicorp/raft"
)

func testMembers(t *testing.T) (members [3]Member) {
	t.Helper()
	for i := range members {
		u, e := net.ListenPacket("udp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		defer u.Close()
		p, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		defer p.Close()
		members[i] = Member{App: u.LocalAddr().String(), Peer: p.Addr().String()}
	}
	return
}

type trialCluster struct {
	t     *testing.T
	dir   string
	nodes [3]*Node
	opts  Options
}

func startTest(t *testing.T, public bool) *trialCluster {
	g := &trialCluster{t: t, dir: filepath.Join(t.TempDir(), "group"), opts: Options{Public: public}}
	if err := Init(g.dir, testMembers(t), public); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for i := range g.nodes {
			g.stop(i)
		}
	})
	for i := range g.nodes {
		g.start(i)
	}
	return g
}
func (g *trialCluster) start(i int) {
	g.t.Helper()
	n, err := Start(filepath.Join(g.dir, nodeID(i)), g.opts)
	if err != nil {
		g.t.Fatal(err)
	}
	g.nodes[i] = n
}
func (g *trialCluster) stop(i int) {
	g.t.Helper()
	if n := g.nodes[i]; n != nil {
		if err := n.Close(); err != nil {
			g.t.Error(err)
		}
		g.nodes[i] = nil
	}
}
func (g *trialCluster) client() *tern.Client {
	g.t.Helper()
	c, err := Dial(g.t.Context(), filepath.Join(g.dir, "client"), g.opts.Public)
	if err != nil {
		g.t.Fatal(err)
	}
	g.t.Cleanup(func() { c.Close() })
	return c
}
func (g *trialCluster) leader() int {
	g.t.Helper()
	for i, n := range g.nodes {
		if n != nil && n.IsLeader() {
			return i
		}
	}
	g.t.Fatal("no majority leader")
	return -1
}
func (g *trialCluster) direct(i int) *tern.Client {
	g.t.Helper()
	cfg, e := clusterpki.Client(filepath.Join(g.dir, "client"))
	if e != nil {
		g.t.Fatal(e)
	}
	c, e := tern.Dial(g.t.Context(), g.nodes[i].cfg.local().App, cfg)
	if e != nil {
		g.t.Fatal(e)
	}
	g.t.Cleanup(func() { c.Close() })
	return c
}

func newCall(t *testing.T) wire.Message {
	t.Helper()
	req, err := tern.NewWrite(wire.Call, "/jobs", 3, []byte(`{"test":1}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func mustCode(t *testing.T, c *tern.Client, m wire.Message, code wire.Code) wire.Message {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 14*time.Second)
	defer cancel()
	r, err := c.RoundTrip(ctx, m)
	if err != nil || r.Code != code {
		t.Fatalf("got %v (%v), want %v", r.Code, err, code)
	}
	return r
}

func readReq(path string) wire.Message {
	return wire.Message{Code: wire.Read, Fields: map[byte][]byte{wire.Target: []byte(path)}}
}

func TestPartitionAndRejoin(t *testing.T) {
	g := startTest(t, false)
	c := g.client()
	req := newCall(t)
	first := mustCode(t, c, req, wire.Result)
	sealReq := newCall(t)
	seal, err := tern.Reference(sealReq, wire.Seal)
	if err != nil {
		t.Fatal(err)
	}
	mustCode(t, c, seal, wire.Sealed)
	old := g.leader()
	isolated := g.direct(old)
	mustCode(t, isolated, readReq("/jobs/1"), wire.Value)
	// 仅切断 Raft 层。旧主的应用连接保持在线，仍必须拒绝读写。
	start := time.Now()
	if err := g.nodes[old].peers.Close(); err != nil {
		t.Fatal(err)
	}
	mustCode(t, isolated, readReq("/jobs/1"), wire.Unavailable)
	stray := newCall(t)
	mustCode(t, isolated, stray, wire.Unavailable)
	check, err := tern.Reference(req, wire.Check)
	if err != nil {
		t.Fatal(err)
	}
	actual := mustCode(t, c, check, wire.Result)
	t.Logf("majority took over in %v", time.Since(start))
	if !bytes.Equal(first.Body, actual.Body) || g.leader() == old {
		t.Fatal("lost receipt or stale leader")
	}
	mustCode(t, c, sealReq, wire.Sealed)
	lost, err := tern.Reference(stray, wire.Check)
	if err != nil {
		t.Fatal(err)
	}
	mustCode(t, c, lost, wire.Unseen)
	mustCode(t, c, req, wire.Result)
	mustCode(t, c, readReq("/jobs/2"), wire.Missing)
	// 旧主隔离期间多数派写入新任务。恢复旧主并关闭新主，再次自动切换。
	second := newCall(t)
	mustCode(t, c, second, wire.Result)
	g.stop(old)
	current := g.leader()
	g.start(old)
	g.stop(current)
	mustCode(t, c, second, wire.Result)
	mustCode(t, c, readReq("/jobs/2"), wire.Value)
	mustCode(t, c, readReq("/jobs/3"), wire.Missing)
}

func TestConditionalFailover(t *testing.T) {
	g := startTest(t, false)
	c := g.client()
	const path = "/versioned"
	put := func(value string, match []byte) wire.Message {
		req, err := tern.NewWrite(wire.Put, path, 2, []byte(value), match)
		if err != nil {
			t.Fatal(err)
		}
		return req
	}
	first := put("one", make([]byte, 16))
	v1 := mustCode(t, c, first, wire.Stored).Fields[wire.Version]
	second := put("two", v1)
	v2 := mustCode(t, c, second, wire.Stored).Fields[wire.Version]
	if bytes.Equal(v1, v2) {
		t.Fatal("version reused")
	}
	old := g.leader()
	g.stop(old)

	// 同一个客户端在换主后并发重放同一笔条件写。历史版本不应覆盖当前版本。
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	results := make(chan error, 8)
	for range cap(results) {
		go func() {
			r, err := c.RoundTrip(ctx, first)
			if err == nil && (r.Code != wire.Stored || !bytes.Equal(r.Fields[wire.Version], v1)) {
				err = errors.New("lost original version")
			}
			results <- err
		}()
	}
	for range cap(results) {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	mustCode(t, c, put("stale", v1), wire.Stale)
	got := mustCode(t, c, readReq(path), wire.Value)
	if !bytes.Equal(got.Fields[wire.Version], v2) || string(got.Body) != "two" {
		t.Fatal("resource regressed")
	}
	del, err := tern.NewWrite(wire.Delete, path, 0, nil, v2)
	if err != nil {
		t.Fatal(err)
	}
	mustCode(t, c, del, wire.Removed)
	g.start(old)
	g.stop(g.leader())
	check, err := tern.Reference(del, wire.Check)
	if err != nil {
		t.Fatal(err)
	}
	mustCode(t, c, check, wire.Removed)
	mustCode(t, c, readReq(path), wire.Missing)
}

func TestCloseWithPendingWrite(t *testing.T) {
	g := startTest(t, false)
	c := g.client()
	mustCode(t, c, newCall(t), wire.Result)
	i := g.leader()
	n := g.nodes[i]
	client := g.direct(i)
	if err := n.peers.Close(); err != nil {
		t.Fatal(err)
	}
	before := n.raft.LastIndex()
	pending := newCall(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = client.RoundTrip(t.Context(), pending)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for n.raft.LastIndex() == before && n.IsLeader() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if n.raft.LastIndex() == before {
		t.Fatal("write did not reach isolated leader")
	}
	g.nodes[i] = nil
	stop := make(chan error, 1)
	go func() { stop <- n.Close() }()
	select {
	case err := <-stop:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown blocked by pending write")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown left a request open")
	}
}

func TestNoQuorum(t *testing.T) {
	g := startTest(t, false)
	c := g.client()
	req := newCall(t)
	mustCode(t, c, req, wire.Result)
	i := g.leader()
	alone := g.direct(i)
	g.stop((i + 1) % 3)
	g.stop((i + 2) % 3)
	// 未决写可能已在本地日志中，不能声称它一定失败。恢复后以原 Op 查询。
	pending := newCall(t)
	mustCode(t, alone, pending, wire.Unavailable)
	mustCode(t, alone, readReq("/jobs/1"), wire.Unavailable)
	g.start((i + 1) % 3)
	mustCode(t, c, req, wire.Result)
	mustCode(t, c, pending, wire.Result)
	mustCode(t, c, readReq("/jobs/2"), wire.Value)
	mustCode(t, c, readReq("/jobs/3"), wire.Missing)
}

func TestCompactionAndRestart(t *testing.T) {
	g := startTest(t, false)
	c := g.client()
	leader := g.leader()
	other, late := (leader+1)%3, (leader+2)%3
	g.stop(late)
	req := newCall(t)
	mustCode(t, c, req, wire.Result)
	for i := range 139 {
		m, e := tern.NewWrite(wire.Put, "/progress", 1, []byte(fmt.Sprint(i)), nil)
		if e != nil {
			t.Fatal(e)
		}
		mustCode(t, c, m, wire.Stored)
	}
	if err := g.nodes[leader].raft.Snapshot().Error(); err != nil {
		t.Fatal(err)
	}
	if first, e := g.nodes[leader].db.FirstIndex(); e != nil || first <= 1 {
		t.Fatal("expected log compaction", first, e)
	}
	g.stop(other)
	g.start(late)
	if m := mustCode(t, c, readReq("/progress"), wire.Value); string(m.Body) != "138" {
		t.Fatal("incomplete snapshot")
	}
	// 仅保留有快照的两个副本，全部关闭并重开。
	g.stop(leader)
	g.stop(late)
	g.start(late)
	g.start(leader)
	c = g.client()
	mustCode(t, c, req, wire.Result)
	mustCode(t, c, readReq("/jobs/2"), wire.Missing)
	if m := mustCode(t, c, readReq("/progress"), wire.Value); string(m.Body) != "138" {
		t.Fatal("lost latest value")
	}
}

func TestClusterRefusesIncompleteHistory(t *testing.T) {
	for _, kind := range []string{"missing", "wrong-node", "gap", "corrupt"} {
		t.Run(kind, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "trial")
			if err := Init(root, testMembers(t), false); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(root, "n1")
			file := filepath.Join(dir, logName)
			switch kind {
			case "missing":
				if err := os.Remove(file); err != nil {
					t.Fatal(err)
				}
			case "wrong-node":
				data, err := os.ReadFile(filepath.Join(root, "n2", logName))
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(file, data, 0600); err != nil {
					t.Fatal(err)
				}
			case "gap", "corrupt":
				db, err := openLog(dir, false)
				if err != nil {
					t.Fatal(err)
				}
				idx := uint64(2)
				if kind == "gap" {
					idx = 3
				}
				if err = db.StoreLog(&raft.Log{Index: idx, Term: 1, Type: raft.LogCommand, Data: []byte("bad")}); err != nil {
					t.Fatal(err)
				}
				if err = db.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if n, err := Start(dir, Options{}); err == nil {
				n.Close()
				t.Fatal("accepted incomplete history")
			}
			if kind == "missing" {
				if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("created empty log")
				}
			}
		})
	}
}
func TestPublicApplicationAndPrivatePeers(t *testing.T) {
	m := testMembers(t)
	m[0].Peer = "203.0.113.2:7231"
	if err := Init(filepath.Join(t.TempDir(), "cluster"), m, true); err == nil {
		t.Fatal("public Raft address accepted")
	}
	g := startTest(t, true)
	c := g.client()
	mustCode(t, c, newCall(t), wire.Result)
	mustCode(t, c, readReq("/jobs/1"), wire.Value)
}
