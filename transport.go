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
	"sync"
	"time"

	"github.com/Xiaoxusheng/ternseal/internal/link"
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

func credentials(cfg *tls.Config, name string, server bool) (*tls.Config, error) {
	return link.Credentials(cfg, name, ALPN, server)
}

func validDNS(name string) bool { return link.ValidDNS(name) }

func quicConfig(server bool) *quic.Config { return link.QUICConfig(server) }

// Handler 只接收完整、通过语法检查的请求和握手验证过的客户端叶证书。
// 处理器须按当前权限鉴权，可并发调用，应在 ctx 取消时及时结束。
type Handler func(ctx context.Context, peer *x509.Certificate, req wire.Message) wire.Message

// Server 拥有监听器，Serve 必须只运行一次。
type Server struct {
	guard       *link.Guard
	listener    *quic.Listener
	transport   *quic.Transport
	handler     Handler
	connections chan struct{}
	streams     chan struct{}
}

// Listen 在指定 UDP 地址建立监听器，严格匹配单一 DNS 服务名。
func Listen(addr, name string, cfg *tls.Config, h Handler) (*Server, error) {
	return listen(addr, name, cfg, h, nil)
}

// PublicOptions 控制公网服务的证书热加载和存量连接撤权。
type PublicOptions = link.PublicOptions

// ListenPublic 启用来源验证、连接和应用层配额。调用方仍需完成逐请求授权。
func ListenPublic(addr, name string, cfg *tls.Config, h Handler, opts PublicOptions) (*Server, error) {
	return listen(addr, name, cfg, h, &opts)
}

func listen(addr, name string, cfg *tls.Config, h Handler, opts *PublicOptions) (*Server, error) {
	if h == nil {
		return nil, errors.New("tern: missing handler")
	}
	// 显式持有底层 UDP socket，确保 Serve 返回时原地址已释放。
	socket, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("tern bind: %w", err)
	}
	tr := &quic.Transport{Conn: socket}
	tlsConfig, guard, err := link.Prepare(tr, cfg, name, ALPN, opts)
	if err != nil {
		socket.Close()
		return nil, err
	}
	l, err := tr.Listen(tlsConfig, quicConfig(true))
	if err != nil {
		socket.Close()
		return nil, fmt.Errorf("tern listen: %w", err)
	}
	return &Server{guard: guard, listener: l, transport: tr, handler: h, connections: make(chan struct{}, 64), streams: make(chan struct{}, 128)}, nil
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
	var release func()
	defer func() {
		conn.CloseWithError(0, "")
		wg.Wait()
		if release != nil {
			release()
		}
	}()
	if state.Used0RTT || len(state.TLS.PeerCertificates) == 0 {
		return
	}
	peer := state.TLS.PeerCertificates[0]
	release = s.guard.Track(conn, peer)
	if release == nil {
		return
	}
	for {
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		if !s.guard.Allow(peer, -1) {
			stream.CancelRead(0x21)
			stream.CancelWrite(0x21)
			stream.ReleaseStreamCredit()
			continue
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
	if s.guard != nil {
		cost := len(req.Body)
		for _, v := range req.Fields {
			cost += len(v)
		}
		if !s.guard.Allow(cert, cost) {
			respond(st, wire.Message{Code: wire.Busy})
			return
		}
	}
	res := s.handler(ctx, cert, req)
	if s.guard != nil && res.Code == wire.Value {
		cost := len(res.Body)
		for _, v := range res.Fields {
			cost += len(v)
		}
		if !s.guard.Allow(cert, cost) {
			res = wire.Message{Code: wire.Busy}
		}
	}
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
