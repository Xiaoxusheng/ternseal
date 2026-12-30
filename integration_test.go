package tern

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/internal/localpki"
	"github.com/Xiaoxusheng/ternseal/store"
	"github.com/Xiaoxusheng/ternseal/wire"
	"github.com/quic-go/quic-go"
)

type testNet struct {
	dir         string
	addr        string
	ctx         context.Context
	tls         *tls.Config
	groupCommit bool
	store       *store.Store
	dbName      string
}

func lab(t *testing.T) *testNet {
	t.Helper()
	return labFor(t, 30*time.Second)
}

func labFor(t *testing.T, timeout time.Duration) *testNet {
	t.Helper()
	dir := t.TempDir()
	if err := localpki.Generate(dir); err != nil {
		t.Fatal(err)
	}
	cfg, err := localpki.Client(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	t.Cleanup(cancel)
	return &testNet{dir: dir, addr: "127.0.0.1:0", ctx: ctx, tls: cfg, dbName: "server.db"}
}
func (n *testNet) start(t *testing.T, hook func(context.Context, wire.Message, wire.Message) wire.Message) func() {
	t.Helper()
	db, err := store.Open(filepath.Join(n.dir, n.dbName), store.Options{Service: "test",
		GroupCommit: n.groupCommit,
		Authorize:   func(id store.Identity, _ wire.Message) bool { return id.Principal == localpki.ClientName }})
	if err != nil {
		t.Fatal(err)
	}
	n.store = db
	cfg, err := localpki.Server(n.dir)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Listen(n.addr, localpki.Host, cfg, func(ctx context.Context, p *x509.Certificate, r wire.Message) wire.Message {
		m := db.Handle(store.Identity{Tenant: "lab", Principal: p.DNSNames[0]}, r)
		if hook != nil {
			return hook(ctx, r, m)
		}
		return m
	})
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	n.addr = s.Addr().String()
	ctx, cancel := context.WithCancel(n.ctx)
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	stop := sync.OnceFunc(func() {
		cancel()
		if e := errors.Join(<-done, db.Close()); e != nil {
			t.Error(e)
		}
	})
	t.Cleanup(stop)
	return stop
}
func (n *testNet) client(t *testing.T) *Client {
	t.Helper()
	c, err := Dial(n.ctx, n.addr, n.tls)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}
func (n *testNet) journal(t *testing.T) *Journal {
	t.Helper()
	return n.journalWithOptions(t, JournalOptions{})
}
func (n *testNet) journalWithOptions(t *testing.T, opts JournalOptions) *Journal {
	t.Helper()
	j, err := OpenJournalWithOptions(filepath.Join(n.dir, "client.db"), opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { j.Close() })
	return j
}
func write(t *testing.T, method wire.Code, target string, f byte, body, match []byte) wire.Message {
	t.Helper()
	m, err := NewWrite(method, target, f, body, match)
	if err != nil {
		t.Fatal(err)
	}
	return m
}
func job(t *testing.T) wire.Message {
	return write(t, wire.Call, "/jobs", 3, []byte("{\"kind\":\"export\"}"), nil)
}
func expect(t *testing.T, m wire.Message, e error, code wire.Code) {
	t.Helper()
	if e != nil || m.Code != code {
		t.Fatalf("got %s err=%v, want %s", m.Code, e, code)
	}
}

// 业务和回执已提交，但服务器尚未发出任何响应字节时断开连接。
// 客户端、服务端均关闭重开数据库，并通过新握手查询原结果。
func TestLostResponseAndRestart(t *testing.T) {
	testLostResponse(t, false)
}

func TestLostResponseAndRestore(t *testing.T) {
	testLostResponse(t, true)
}

func testLostResponse(t *testing.T, restore bool) {
	t.Helper()
	n := lab(t)
	n.groupCommit = restore
	committed := make(chan wire.Message, 1)
	stop := n.start(t, func(ctx context.Context, req, res wire.Message) wire.Message {
		if req.Code == wire.Call {
			committed <- res
			<-ctx.Done()
		}
		return res
	})
	c, j := n.client(t), n.journal(t)
	req := job(t)
	id, err := j.Prepare(c, req)
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { _, e := j.Send(n.ctx, c, id); result <- e }()
	var before wire.Message
	select {
	case before = <-committed:
	case <-n.ctx.Done():
		t.Fatal(n.ctx.Err())
	}
	expect(t, before, nil, wire.Result)
	c.Close()
	if err = <-result; err == nil {
		t.Fatal("response unexpectedly delivered")
	}
	// 试验中没有其他写入方。提交已确认且响应丢失，此时固定库外记录。
	var record store.SnapshotRecord
	snapshot := filepath.Join(n.dir, "snapshot.db")
	if restore {
		record, err = n.store.Backup(snapshot)
		if err != nil {
			t.Fatal(err)
		}
	}
	stop()
	if err = j.Close(); err != nil {
		t.Fatal(err)
	}
	if restore {
		n.dbName = "restored.db"
		if err = store.RestoreSnapshot(snapshot, filepath.Join(n.dir, n.dbName), record); err != nil {
			t.Fatal(err)
		}
	}
	n.start(t, nil)
	c, j = n.client(t), n.journal(t)
	items, err := j.List()
	if err != nil || len(items) != 1 || items[0].State != "PENDING" {
		t.Fatal(items, err)
	}
	res, err := j.Check(n.ctx, c, id)
	expect(t, res, err, wire.Result)
	if !bytes.Equal(before.Body, res.Body) || string(res.Body) != "{\"job\":1}" {
		t.Fatal("changed receipt")
	}
	local, ok, err := j.Result(id)
	if err != nil || !ok || !bytes.Equal(local.Body, before.Body) {
		t.Fatal("local receipt missing", err)
	}
	res, err = c.RoundTrip(n.ctx, req)
	expect(t, res, err, wire.Result)
	res, err = c.Read(n.ctx, "/jobs/2")
	expect(t, res, err, wire.Missing)
	if _, err = j.Send(n.ctx, c, id); err == nil {
		t.Fatal("resubmitted terminal request")
	}
	items, err = j.List()
	if err != nil || items[0].State != "DONE/RESULT" {
		t.Fatal(items, err)
	}
}

func TestSealAndClientRecovery(t *testing.T) {
	n := lab(t)
	n.start(t, nil)
	c, j := n.client(t), n.journal(t)
	req := job(t)
	id, err := j.Prepare(c, req)
	if err != nil {
		t.Fatal(err)
	}
	m, e := j.Check(n.ctx, c, id)
	expect(t, m, e, wire.Unseen)
	ctx, cancel := context.WithCancel(n.ctx)
	cancel()
	if _, err = j.Seal(ctx, c, id); err == nil {
		t.Fatal("canceled seal sent")
	}
	j.Close()
	j = n.journal(t)
	if _, err = j.Send(n.ctx, c, id); err == nil {
		t.Fatal("send after STOPPING")
	}
	m, e = j.Seal(n.ctx, c, id)
	expect(t, m, e, wire.Sealed)
	m, e = c.RoundTrip(n.ctx, req)
	expect(t, m, e, wire.Sealed)
	m, e = j.Check(n.ctx, c, id)
	expect(t, m, e, wire.Sealed)
	req.Body = []byte("{}")
	m, e = c.RoundTrip(n.ctx, req)
	expect(t, m, e, wire.Conflict)
	if _, err = j.Prepare(c, req); err == nil {
		t.Fatal("allowed changed bytes")
	}
	other := lab(t)
	other.start(t, nil)
	if _, err = j.Check(n.ctx, other.client(t), id); err == nil {
		t.Fatal("allowed wrong binding")
	}
}

func TestConcurrentConnections(t *testing.T) {
	n := lab(t)
	n.start(t, nil)
	clients := [2]*Client{n.client(t), n.client(t)}
	req := job(t)
	var wg sync.WaitGroup
	for i := range 100 {
		wg.Go(func() {
			m, err := clients[i%2].RoundTrip(n.ctx, req)
			if err != nil || m.Code != wire.Result || string(m.Body) != "{\"job\":1}" {
				t.Errorf("duplicate %d: %v %v", i, m.Code, err)
			}
		})
	}
	wg.Wait()
	r, err := clients[0].Read(n.ctx, "/jobs/2")
	expect(t, r, err, wire.Missing)
}

func TestLargeBodyConditionalAndReplay(t *testing.T) {
	n := lab(t)
	n.start(t, nil)
	c := n.client(t)
	data := bytes.Repeat([]byte{0, 255, 1, 2}, wire.MaxBody/4)
	create := write(t, wire.Put, "/a", 1, data, make([]byte, 16))
	s, e := c.RoundTrip(n.ctx, create)
	expect(t, s, e, wire.Stored)
	v := s.Fields[wire.Version]
	r, e := c.Read(n.ctx, "/a")
	expect(t, r, e, wire.Value)
	if !bytes.Equal(data, r.Body) || !bytes.Equal(v, r.Fields[wire.Version]) {
		t.Fatal("body/version mismatch")
	}
	update := write(t, wire.Put, "/a", 2, []byte("你好"), v)
	m, e := c.RoundTrip(n.ctx, update)
	expect(t, m, e, wire.Stored)
	r, e = c.RoundTrip(n.ctx, create)
	expect(t, r, e, wire.Stored)
	if !bytes.Equal(r.Fields[wire.Version], v) {
		t.Fatal("did not return original version")
	}
	del := write(t, wire.Delete, "/a", 0, nil, v)
	r, e = c.RoundTrip(n.ctx, del)
	expect(t, r, e, wire.Stale)
	del = write(t, wire.Delete, "/a", 0, nil, m.Fields[wire.Version])
	r, e = c.RoundTrip(n.ctx, del)
	expect(t, r, e, wire.Removed)
	r, e = c.Read(n.ctx, "/a")
	expect(t, r, e, wire.Missing)
}

func TestStreamBoundaries(t *testing.T) {
	n := lab(t)
	var calls atomic.Int64
	n.start(t, func(_ context.Context, r, m wire.Message) wire.Message {
		if r.Code == wire.Call {
			calls.Add(1)
		}
		return m
	})
	c := n.client(t)
	stream := func() *quic.Stream {
		s, e := c.conn.OpenStreamSync(n.ctx)
		if e != nil {
			t.Fatal(e)
		}
		s.SetDeadline(time.Now().Add(5 * time.Second))
		return s
	}
	data, _ := wire.Encode(job(t))
	s := stream()
	for i := range data {
		if _, e := s.Write(data[i : i+1]); e != nil {
			t.Fatal(e)
		}
	}
	// 在缺少 FIN 的流旁路使用同一连接，既不提交也不阻塞其它流。
	m, err := c.Read(n.ctx, "/jobs/1")
	expect(t, m, err, wire.Missing)
	if calls.Load() != 0 {
		t.Fatal("executed before FIN")
	}
	s.Close()
	m, err = wire.ReceiveResponse(s)
	expect(t, m, err, wire.Result)
	for _, bad := range [][]byte{data[:len(data)-1], append(bytes.Clone(data), 0)} {
		s = stream()
		s.Write(bad)
		s.Close()
		m, err = wire.ReceiveResponse(s)
		expect(t, m, err, wire.Malformed)
	}
	header := bytes.Clone(data[:12])
	binary.BigEndian.PutUint32(header[8:], wire.MaxBody+1)
	s = stream()
	s.Write(header) // 不发 FIN，超限仍须立即返回完整错误
	m, err = wire.ReceiveResponse(s)
	expect(t, m, err, wire.TooLarge)
	s.CancelWrite(stopUpload)
	m, err = c.Read(n.ctx, "/jobs/1")
	expect(t, m, err, wire.Value)
	if calls.Load() != 1 {
		t.Fatal("malformed request reached handler")
	}
}

func TestRejectInvalidHandshake(t *testing.T) {
	n := lab(t)
	var requests atomic.Int64
	n.start(t, func(_ context.Context, _, m wire.Message) wire.Message { requests.Add(1); return m })
	for _, alt := range []string{"sni", "alpn", "certificate"} {
		t.Run(alt, func(t *testing.T) {
			cfg := n.tls.Clone()
			cfg.NextProtos = []string{ALPN}
			switch alt {
			case "sni":
				cfg.ServerName = "wrong.test"
			case "alpn":
				cfg.NextProtos = []string{"no-tern"}
			case "certificate":
				cfg.Certificates = nil
			}
			ctx, cancel := context.WithTimeout(n.ctx, 4*time.Second)
			defer cancel()
			conn, err := quic.DialAddr(ctx, n.addr, cfg, quicConfig(false))
			if err == nil {
				defer conn.CloseWithError(0, "")
				// TLS 客户端可能先于服务端知道握手的最终结果。
				cl := &Client{conn: conn}
				if _, err = cl.Read(ctx, "/"); err == nil {
					t.Fatal("invalid peer connected")
				}
			}
		})
	}
	if requests.Load() != 0 {
		t.Fatal("unauthenticated request executed")
	}
}

func TestRejectInvalidResults(t *testing.T) {
	n := lab(t)
	n.start(t, func(_ context.Context, r, m wire.Message) wire.Message {
		if r.Code == wire.Check {
			return wire.Message{Code: wire.Stale}
		}
		if r.Code == wire.Read {
			return wire.Message{Code: wire.Stored}
		}
		return m
	})
	c, j := n.client(t), n.journal(t)
	w := write(t, wire.Put, "/a", 2, nil, nil)
	id, err := j.Prepare(c, w)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = j.Check(n.ctx, c, id); err == nil {
		t.Fatal("accepted STALE for unconditional PUT")
	}
	if _, err = c.Read(n.ctx, "/a"); err == nil {
		t.Fatal("accepted invalid result")
	}
	for i, s := range []string{"", "127.0.0.1", "a.", "a..b", "BAD", "-a"} {
		if validDNS(s) {
			t.Error(fmt.Sprintf("invalid DNS accepted, case %d", i))
		}
	}
}
