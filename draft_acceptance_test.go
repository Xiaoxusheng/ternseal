package tern

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/internal/localpki"
	"github.com/Xiaoxusheng/ternseal/store"
	"github.com/Xiaoxusheng/ternseal/wire"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

// V03 的创建时间固定。只在此回环测试的存储层使用向量时钟，证书仍按真实时间验证。
func TestDraftV03AndOverload(t *testing.T) {
	raw, err := os.ReadFile("testdata/tern-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct{ Cases []struct{ ID, Hex string } }
	if err = json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	var frame []byte
	for _, v := range corpus.Cases {
		if v.ID == "V03" {
			frame, err = hex.DecodeString(v.Hex)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	req, err := wire.Decode(frame)
	expect(t, req, err, wire.Put)
	now := time.UnixMilli(int64(binary.BigEndian.Uint64(req.Fields[wire.Op])))
	n := lab(t)
	db, err := store.Open(filepath.Join(n.dir, n.dbName), store.Options{
		Service: "acceptance", Now: func() time.Time { return now },
		Authorize: func(id store.Identity, _ wire.Message) bool { return id.Principal == localpki.ClientName },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	cfg, err := localpki.Server(n.dir)
	if err != nil {
		t.Fatal(err)
	}
	var puts atomic.Int32
	srv, err := Listen(n.addr, localpki.Host, cfg, func(_ context.Context, peer *x509.Certificate, req wire.Message) wire.Message {
		if req.Code == wire.Put {
			puts.Add(1)
		}
		return db.Handle(store.Identity{Tenant: "a", Principal: peer.DNSNames[0]}, req)
	})
	if err != nil {
		t.Fatal(err)
	}
	n.addr = srv.Addr().String()
	ctx, cancel := context.WithCancel(n.ctx)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	c := n.client(t)
	t.Run("A01", func(t *testing.T) {
		stream, err := c.conn.OpenStreamSync(n.ctx)
		if err != nil {
			t.Fatal(err)
		}
		stream.SetDeadline(time.Now().Add(10 * time.Second))
		for i := range frame {
			if _, err = stream.Write(frame[i : i+1]); err != nil {
				t.Fatal(err)
			}
		}
		query, err := Reference(req, wire.Check)
		if err != nil {
			t.Fatal(err)
		}
		m, err := c.RoundTrip(n.ctx, query)
		expect(t, m, err, wire.Unseen)
		m, err = c.Read(n.ctx, "/a")
		expect(t, m, err, wire.Missing)
		if puts.Load() != 0 {
			t.Fatal("V03 reached handler before FIN")
		}
		if err = stream.Close(); err != nil {
			t.Fatal(err)
		}
		m, err = wire.ReceiveResponse(stream)
		expect(t, m, err, wire.Stored)
		latest, err := c.Read(n.ctx, "/a")
		expect(t, latest, err, wire.Value)
		if puts.Load() != 1 || !bytes.Equal(latest.Body, req.Body) || !bytes.Equal(latest.Fields[wire.Version], m.Fields[wire.Version]) {
			t.Fatal("V03 not committed exactly once")
		}
	})
	t.Run("A02", func(t *testing.T) {
		clients := [2]*Client{c, n.client(t)}
		call := job(t)
		copy(call.Fields[wire.Op][:8], req.Fields[wire.Op][:8])
		query, err := Reference(call, wire.Check)
		if err != nil {
			t.Fatal(err)
		}
		// 占满处理槽，不生成无关流量或使用概率性超时。等待前一个请求完全释放。
		for range cap(srv.streams) {
			select {
			case srv.streams <- struct{}{}:
			case <-n.ctx.Done():
				t.Fatal(n.ctx.Err())
			}
		}
		reply, err := c.RoundTrip(n.ctx, call)
		for range cap(srv.streams) {
			<-srv.streams
		}
		expect(t, reply, err, wire.Busy)
		reply, err = c.RoundTrip(n.ctx, query)
		expect(t, reply, err, wire.Unseen)

		var wg sync.WaitGroup
		for i := range 100 {
			wg.Go(func() {
				m, e := clients[i%2].RoundTrip(n.ctx, call)
				if e != nil || m.Code != wire.Result || string(m.Body) != "{\"job\":1}" {
					t.Errorf("CALL %d: %s %v", i, m.Code, e)
				}
			})
		}
		wg.Wait()
		reply, err = c.RoundTrip(n.ctx, query)
		expect(t, reply, err, wire.Result)
		if string(reply.Body) != "{\"job\":1}" {
			t.Fatal("unexpected result")
		}
		reply, err = c.Read(n.ctx, "/jobs/2")
		expect(t, reply, err, wire.Missing)
	})
}

func TestDraftA03LostPut(t *testing.T) {
	n := lab(t)
	put := write(t, wire.Put, "/config", 2, []byte("first"), make([]byte, 16))
	committed := make(chan wire.Message, 1)
	var once atomic.Bool
	n.start(t, func(ctx context.Context, req, res wire.Message) wire.Message {
		if req.Code == wire.Put && once.CompareAndSwap(false, true) {
			committed <- res
			<-ctx.Done()
		}
		return res
	})
	first := n.client(t)
	result := make(chan error, 1)
	go func() { _, e := first.RoundTrip(n.ctx, put); result <- e }()
	var orig wire.Message
	select {
	case orig = <-committed:
	case <-n.ctx.Done():
		t.Fatal(n.ctx.Err())
	}
	expect(t, orig, nil, wire.Stored)
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("expected lost PUT response", err)
	}

	c := n.client(t)
	next := write(t, wire.Put, "/config", 2, []byte("second"), orig.Fields[wire.Version])
	updated, e := c.RoundTrip(n.ctx, next)
	expect(t, updated, e, wire.Stored)
	replay, e := c.RoundTrip(n.ctx, put)
	expect(t, replay, e, wire.Stored)
	current, e := c.Read(n.ctx, "/config")
	expect(t, current, e, wire.Value)
	if !bytes.Equal(replay.Fields[wire.Version], orig.Fields[wire.Version]) ||
		bytes.Equal(updated.Fields[wire.Version], orig.Fields[wire.Version]) ||
		!bytes.Equal(current.Fields[wire.Version], updated.Fields[wire.Version]) ||
		!bytes.Equal(current.Body, next.Body) {
		t.Fatal("replay changed current value or historical receipt")
	}
}

func TestDraftA06StaleBeforePolicy(t *testing.T) {
	n := lab(t)
	n.start(t, nil)
	c := n.client(t)
	// 本例使用全新的 Go 存储，首个资源版本序号为 1。客户端在实际使用时应将版本视为不透明值。
	version := make([]byte, 16)
	version[15] = 1
	const path = "/jobs/1"
	blocked := write(t, wire.Put, path, 2, []byte("blocked"), version)
	m, err := c.RoundTrip(n.ctx, blocked)
	expect(t, m, err, wire.Stale)
	call := job(t)
	m, err = c.RoundTrip(n.ctx, call)
	expect(t, m, err, wire.Result)
	checkJob := func() {
		t.Helper()
		m, err := c.Read(n.ctx, path)
		expect(t, m, err, wire.Value)
		if !bytes.Equal(m.Body, call.Body) || !bytes.Equal(m.Fields[wire.Version], version) {
			t.Fatal("wrong job or version")
		}
	}
	checkJob()
	// 新请求已经满足条件，触发保留路径规则。旧请求仍须回放最初的 STALE。
	fresh := write(t, wire.Put, path, 2, blocked.Body, version)
	m, err = c.RoundTrip(n.ctx, fresh)
	expect(t, m, err, wire.Rejected)
	m, err = c.RoundTrip(n.ctx, blocked)
	expect(t, m, err, wire.Stale)
	query, err := Reference(blocked, wire.Check)
	if err != nil {
		t.Fatal(err)
	}
	m, err = c.RoundTrip(n.ctx, query)
	expect(t, m, err, wire.Stale)
	checkJob()
}

func TestDraftA14WrongClientCA(t *testing.T) {
	n, other := lab(t), lab(t)
	var calls atomic.Int32
	n.start(t, func(_ context.Context, req, res wire.Message) wire.Message {
		if req.Code == wire.Call {
			calls.Add(1)
		}
		return res
	})
	ctx, cancel := context.WithTimeout(n.ctx, 4*time.Second)
	defer cancel()
	cfg := n.tls.Clone()
	cfg.NextProtos = []string{ALPN}
	// 保留对真实服务端的信任，强制提交另一个 CA 签发的同名客户端叶证书。
	var offered atomic.Bool
	cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		offered.Store(true)
		return &other.tls.Certificates[0], nil
	}
	call := job(t)
	conn, err := quic.DialAddr(ctx, n.addr, cfg, quicConfig(false))
	if err == nil {
		defer conn.CloseWithError(0, "")
		_, err = (&Client{conn: conn}).RoundTrip(ctx, call)
	}
	var te *quic.TransportError
	if !offered.Load() || !errors.As(err, &te) || !te.Remote || te.ErrorCode < 0x100 || te.ErrorCode > 0x1ff {
		t.Fatalf("expected remote TLS alert for wrong client CA, got %v", err)
	}
	query, err := Reference(call, wire.Check)
	if err != nil {
		t.Fatal(err)
	}
	m, err := n.client(t).RoundTrip(n.ctx, query)
	expect(t, m, err, wire.Unseen)
	if calls.Load() != 0 {
		t.Fatal("unauthorized CALL dispatched")
	}
}

// 只在测试时借用另一个回环监听器签发会话票据，Tern 服务自身从不签发或接纳票据。
type draftCache struct {
	tls.ClientSessionCache
	issued chan struct{}
}

func (s draftCache) Put(key string, ticket *tls.ClientSessionState) {
	s.ClientSessionCache.Put(key, ticket)
	if ticket != nil {
		select {
		case s.issued <- struct{}{}:
		default:
		}
	}
}

type draftSocket interface {
	net.PacketConn
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
}

// 暂缓客户端读取第一个服务端包，直到确认早期流已发出，避免回环握手抢先完成。
type draftGate struct {
	draftSocket
	ctx  context.Context
	sent chan struct{}
	once sync.Once
}

func (g *draftGate) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case <-g.ctx.Done():
		return 0, nil, g.ctx.Err()
	case <-g.sent:
	}
	return g.draftSocket.ReadFrom(b)
}

type draftTrace struct{ gate *draftGate }

func (t draftTrace) AddProducer() qlogwriter.Recorder { return t }
func (t draftTrace) Close() error                     { return nil }
func (t draftTrace) RecordEvent(e qlogwriter.Event) {
	p, ok := e.(qlog.PacketSent)
	if !ok || p.Header.PacketType != qlog.PacketType0RTT {
		return
	}
	for _, f := range p.Frames {
		if s, ok := f.Frame.(*qlog.StreamFrame); ok && s.Length > 0 {
			t.gate.once.Do(func() { close(t.gate.sent) })
		}
	}
}

func TestDraftA14RejectEarlyData(t *testing.T) {
	n := lab(t)
	ctx, cancel := context.WithTimeout(n.ctx, 8*time.Second)
	defer cancel()
	issuer, err := localpki.Server(n.dir)
	if err != nil {
		t.Fatal(err)
	}
	issuer.NextProtos = []string{ALPN}
	issuer.SessionTicketsDisabled = false
	conf := quicConfig(true)
	conf.Allow0RTT = true
	listener, err := quic.ListenAddrEarly(n.addr, issuer, conf)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	cache := draftCache{tls.NewLRUClientSessionCache(1), make(chan struct{}, 1)}
	cfg := n.tls.Clone()
	cfg.NextProtos = []string{ALPN}
	cfg.SessionTicketsDisabled = false
	cfg.ClientSessionCache = cache
	first, err := quic.DialAddr(ctx, listener.Addr().String(), cfg, quicConfig(false))
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-cache.issued:
	case <-ctx.Done():
		first.CloseWithError(0, "")
		t.Fatal("test ticket missing")
	}
	first.CloseWithError(0, "")
	var requests atomic.Int32
	n.start(t, func(_ context.Context, req, res wire.Message) wire.Message {
		if req.Code == wire.Call {
			requests.Add(1)
		}
		return res
	})
	addr, err := net.ResolveUDPAddr("udp4", n.addr)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	gate := &draftGate{draftSocket: pc, ctx: ctx, sent: make(chan struct{})}
	tr := &quic.Transport{Conn: gate}
	defer tr.Close()
	qc := quicConfig(false)
	qc.Tracer = func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return draftTrace{gate} }
	attempt, err := tr.DialEarly(ctx, addr, cfg, qc)
	if err != nil {
		t.Fatal(err)
	}
	defer attempt.CloseWithError(0, "")
	call := job(t)
	_, err = (&Client{conn: attempt}).RoundTrip(ctx, call)
	if !errors.Is(err, quic.Err0RTTRejected) {
		t.Fatal("early data was not rejected", err)
	}
	select {
	case <-gate.sent:
	default:
		t.Fatal("missing early stream")
	}
	c := n.client(t)
	query, err := Reference(call, wire.Check)
	if err != nil {
		t.Fatal(err)
	}
	m, err := c.RoundTrip(ctx, query)
	expect(t, m, err, wire.Unseen)
	m, err = c.Read(ctx, "/jobs/1")
	expect(t, m, err, wire.Missing)
	if requests.Load() != 0 {
		t.Fatal("unexpected CALL dispatch")
	}
}
