// Package tern implements Tern/1 draft 01 over mutually authenticated QUIC.
// See Journal for durable writes and the wire package for the on-stream format.
package tern

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
	"github.com/quic-go/quic-go"
)

const ALPN = "tern/1-d01"

const (
	cancelStream  = 0x10
	stopUpload    = 0x11
	timeoutStream = 0x12
	internalError = 0x14
	maxDuration   = 60 * time.Second
	idleRead      = 10 * time.Second
)

// Credentials 只接受一个静态本地证书，避免连接协商时变更主体。
func credentials(cfg *tls.Config, name string, server bool) (*tls.Config, error) {
	if !validDNS(name) {
		return nil, errors.New("tern: invalid service DNS name")
	}
	if cfg == nil || len(cfg.Certificates) != 1 || len(cfg.Certificates[0].Certificate) == 0 ||
		cfg.Certificates[0].PrivateKey == nil || cfg.InsecureSkipVerify ||
		cfg.GetConfigForClient != nil || cfg.GetClientCertificate != nil || cfg.GetCertificate != nil {
		return nil, errors.New("tern: require one static certificate and verified TLS")
	}
	c := cfg.Clone()
	c.MinVersion, c.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
	c.SessionTicketsDisabled = true
	c.ClientSessionCache = nil
	c.NextProtos = []string{ALPN}
	previous := c.VerifyConnection
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.DidResume || len(cs.VerifiedChains) == 0 || cs.NegotiatedProtocol != ALPN || cs.ServerName != name {
			return errors.New("tern: failed peer, SNI or ALPN verification")
		}
		if previous != nil {
			return previous(cs)
		}
		return nil
	}
	if server {
		if c.ClientCAs == nil {
			return nil, errors.New("tern: missing client CA pool")
		}
		c.ClientAuth = tls.RequireAndVerifyClientCert
		c.GetConfigForClient = func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			if hi.ServerName != name {
				return nil, errors.New("tern: unknown server name")
			}
			return nil, nil
		}
	}
	return c, nil
}

func validDNS(s string) bool {
	if len(s) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return false
	}
	for _, p := range strings.Split(s, ".") {
		if len(p) < 1 || len(p) > 63 || p[0] == '-' || p[len(p)-1] == '-' {
			return false
		}
		for _, c := range p {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func quicConfig(server bool) *quic.Config {
	streams := int64(-1)
	if server {
		streams = 32
	}
	return &quic.Config{
		Versions: []quic.Version{quic.Version1}, MaxIncomingStreams: streams,
		MaxIncomingUniStreams: -1, MaxIdleTimeout: 90 * time.Second,
		InitialStreamReceiveWindow: 64 << 10, MaxStreamReceiveWindow: 1 << 20,
		InitialConnectionReceiveWindow: 1 << 20, MaxConnectionReceiveWindow: 8 << 20,
		RequireStreamCreditRelease: server, Allow0RTT: false,
	}
}

// Handler 只接收完整、通过语法检查的请求和握手验证过的客户端叶证书。
// 处理器须按当前权限鉴权，可并发调用，应在 ctx 取消时及时结束。
type Handler func(ctx context.Context, peer *x509.Certificate, req wire.Message) wire.Message

// Server 拥有监听器，Serve 必须只运行一次。
type Server struct {
	listener    *quic.Listener
	transport   *quic.Transport
	handler     Handler
	connections chan struct{}
	streams     chan struct{}
}

// Listen 在指定 UDP 地址建立监听器，严格匹配单一 DNS 服务名。
func Listen(addr, name string, cfg *tls.Config, h Handler) (*Server, error) {
	if h == nil {
		return nil, errors.New("tern: missing handler")
	}
	tlsConfig, err := credentials(cfg, name, true)
	if err != nil {
		return nil, err
	}
	// 显式持有底层 UDP socket，确保 Serve 返回时原地址已释放。
	socket, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("tern bind: %w", err)
	}
	tr := &quic.Transport{Conn: socket}
	l, err := tr.Listen(tlsConfig, quicConfig(true))
	if err != nil {
		socket.Close()
		return nil, fmt.Errorf("tern listen: %w", err)
	}
	return &Server{listener: l, transport: tr, handler: h, connections: make(chan struct{}, 64), streams: make(chan struct{}, 128)}, nil
}

func (s *Server) Addr() net.Addr { return s.listener.Addr() }

// Serve 在 ctx 取消后关闭连接，等待已启动的处理器退出，然后返回 nil。
func (s *Server) Serve(ctx context.Context) (err error) {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() {
		cancel()
		err = errors.Join(err, s.listener.Close())
		wg.Wait()
		err = errors.Join(err, s.transport.Close(), s.transport.Conn.Close())
	}()
	for {
		conn, err := s.listener.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("tern accept: %w", err)
		}
		select {
		case s.connections <- struct{}{}:
			wg.Go(func() { defer func() { <-s.connections }(); s.connection(ctx, conn) })
		default:
			conn.CloseWithError(internalError, "capacity")
		}
	}
}

func (s *Server) connection(ctx context.Context, conn *quic.Conn) {
	state := conn.ConnectionState()
	var wg sync.WaitGroup
	defer func() { conn.CloseWithError(0, ""); wg.Wait() }()
	if state.Used0RTT || len(state.TLS.PeerCertificates) == 0 {
		return
	}
	peer := state.TLS.PeerCertificates[0]
	for {
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		select {
		case s.streams <- struct{}{}:
			wg.Go(func() {
				defer func() { stream.ReleaseStreamCredit(); <-s.streams }()
				s.serveStream(conn.Context(), stream, peer)
			})
		default:
			stream.SetDeadline(time.Now().Add(time.Second))
			stream.CancelRead(stopUpload)
			respond(stream, wire.Message{Code: wire.Busy})
			stream.ReleaseStreamCredit()
		}
	}
}

type streamReader struct {
	stream *quic.Stream
	until  time.Time
}

func (r streamReader) Read(p []byte) (int, error) {
	d := time.Now().Add(idleRead)
	if d.After(r.until) {
		d = r.until
	}
	if err := r.stream.SetReadDeadline(d); err != nil {
		return 0, err
	}
	return r.stream.Read(p)
}

func (s *Server) serveStream(ctx context.Context, st *quic.Stream, cert *x509.Certificate) {
	until := time.Now().Add(maxDuration)
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	st.SetWriteDeadline(until)
	req, err := wire.ReceiveRequest(streamReader{st, until})
	if err != nil || !req.Code.IsRequest() {
		code := wire.Malformed
		if err != nil {
			code = wire.ErrorCode(err)
		}
		if code == 0 {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				st.CancelRead(timeoutStream)
				st.CancelWrite(timeoutStream)
			} else {
				st.CancelRead(cancelStream)
				st.CancelWrite(cancelStream)
			}
			return
		}
		st.CancelRead(stopUpload)
		respond(st, wire.Message{Code: code})
		return
	}
	res := s.handler(ctx, cert, req)
	if err := wire.ValidateResponse(req, res); err != nil {
		st.CancelWrite(internalError)
		return
	}
	respond(st, res)
}

func respond(st *quic.Stream, m wire.Message) {
	b, err := wire.Encode(m)
	if err == nil {
		if _, err = st.Write(b); err == nil {
			err = st.Close()
		}
	}
	if err != nil {
		st.CancelWrite(internalError)
	}
}
