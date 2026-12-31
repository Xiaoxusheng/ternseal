package live

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/Xiaoxusheng/ternseal/internal/link"
	"github.com/quic-go/quic-go"
)

// Action 允许调用方分别授权订阅、发布、观看和推流。
type Action string

const (
	Publish   Action = "publish"
	Subscribe Action = "subscribe"
	Stream    Action = "stream"
	Watch     Action = "watch"
)

// Authorize 既在打开流时执行，也在事件、视频和心跳期间执行。
// 回调必须并发安全、快速返回，并检查当前用户对该主题的权限。
type Authorize func(*x509.Certificate, string, Action) bool

// Server 为单个配对组服务。订阅回放使用 History，直播数据只驻留内存。
type Server struct {
	guard     *link.Guard
	listener  *quic.Listener
	transport *quic.Transport
	history   *History
	allow     Authorize
	media     mediaHub
	sessions  chan struct{}
	workers   chan struct{}
}

func liveConfig(server bool) *quic.Config {
	c := link.QUICConfig(server)
	if server {
		c.MaxIncomingStreams = 12
	} else {
		c.KeepAlivePeriod = 15 * time.Second
	}
	return c
}

// Listen 绑定指定 UDP 地址，只接受实时模式的完整双向 TLS 握手。
// 调用方持有 history，须在 Serve 退出后再关闭它。
func Listen(addr, name string, cfg *tls.Config, history *History, allow Authorize) (*Server, error) {
	return listen(addr, name, cfg, history, allow, nil)
}

// PublicOptions 在握手时加载当前证书并定期复核连接。
type PublicOptions = link.PublicOptions

// ListenPublic 在实时服务上启用公网来源验证与流量限制。
func ListenPublic(addr, name string, cfg *tls.Config, history *History, allow Authorize, opts PublicOptions) (*Server, error) {
	return listen(addr, name, cfg, history, allow, &opts)
}

func listen(addr, name string, cfg *tls.Config, history *History, allow Authorize, opts *PublicOptions) (*Server, error) {
	if history == nil || allow == nil {
		return nil, ErrInvalid
	}
	sock, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, err
	}
	tr := &quic.Transport{Conn: sock}
	tc, guard, err := link.Prepare(tr, cfg, name, ALPN, opts)
	if err != nil {
		sock.Close()
		return nil, err
	}
	ln, err := tr.Listen(tc, liveConfig(true))
	if err != nil {
		sock.Close()
		return nil, err
	}
	return &Server{guard: guard, listener: ln, transport: tr, history: history, allow: allow, sessions: make(chan struct{}, 64), workers: make(chan struct{}, 128)}, nil
}

func (s *Server) Addr() net.Addr { return s.listener.Addr() }

// Serve 必须执行一次。取消 ctx 后等待所有连接及其流退出。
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
		c, e := s.listener.Accept(ctx)
		if e != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("live: accept: %w", e)
		}
		select {
		case s.sessions <- struct{}{}:
			wg.Go(func() { defer func() { <-s.sessions }(); s.session(ctx, c) })
		default:
			c.CloseWithError(0x21, "capacity")
		}
	}
}

func (s *Server) session(ctx context.Context, c *quic.Conn) {
	var wg sync.WaitGroup
	var release func()
	defer func() {
		c.CloseWithError(0, "")
		wg.Wait()
		if release != nil {
			release()
		}
	}()
	state := c.ConnectionState()
	if state.Used0RTT || len(state.TLS.PeerCertificates) == 0 {
		return
	}
	cert := state.TLS.PeerCertificates[0]
	release = s.guard.Track(c, cert)
	if release == nil {
		return
	}
	for {
		st, err := c.AcceptStream(ctx)
		if err != nil {
			return
		}
		if !s.guard.Allow(cert, -1) {
			st.CancelRead(0x21)
			st.CancelWrite(0x21)
			st.ReleaseStreamCredit()
			continue
		}
		select {
		case s.workers <- struct{}{}:
			wg.Go(func() {
				defer func() { st.ReleaseStreamCredit(); <-s.workers }()
				s.handle(st, cert)
			})
		default:
			st.CancelRead(0x21)
			st.CancelWrite(0x21)
			st.ReleaseStreamCredit()
		}
	}
}

func (s *Server) handle(st *quic.Stream, cert *x509.Certificate) {
	err := s.route(st, cert)
	if err != nil {
		// 不将存储错误、路径或对端文本写入响应。
		st.CancelRead(0x20)
		if send(st, failure, []byte{reason(err)}) != nil {
			st.CancelWrite(0x20)
			return
		}
	}
	if st.Close() != nil {
		st.CancelWrite(0x20)
	}
}

func (s *Server) route(st *quic.Stream, cert *x509.Certificate) error {
	k, b, err := read(st)
	if err != nil {
		return err
	}
	topic, arg, err := parseOpen(k, b)
	if err != nil {
		return err
	}
	action := Subscribe
	switch k {
	case publish:
		action = Publish
	case stream:
		action = Stream
	case watch:
		action = Watch
	}
	allowed := func() bool {
		now := time.Now()
		return !now.Before(cert.NotBefore) && now.Before(cert.NotAfter) && s.allow(cert, topic, action)
	}
	if !allowed() {
		return ErrDenied
	}
	charge := func(n int) bool { return s.guard.Allow(cert, n) }
	switch k {
	case publish:
		if !charge(len(arg)) {
			return ErrCapacity
		}
		if err := expectFIN(st); err != nil {
			return err
		}
		if !allowed() {
			return ErrDenied
		}
		pos, err := s.history.Publish(topic, arg)
		if err != nil {
			return err
		}
		return send(st, ready, pos.encode())
	case subscribe, tail:
		var after Cursor
		if len(arg) > 0 {
			after, err = decodeCursor(arg)
			if err != nil {
				return err
			}
		}
		pos, err := s.history.Start(topic, after, k == tail)
		if err != nil {
			return err
		}
		if err = send(st, ready, pos.encode()); err != nil {
			return err
		}
		return s.events(st, topic, pos, allowed, charge)
	case stream:
		return s.ingest(st, topic, allowed, charge)
	case watch:
		if err := expectFIN(st); err != nil {
			return err
		}
		return s.relay(st, topic, allowed, charge)
	}
	return ErrInvalid
}

func (s *Server) events(st *quic.Stream, topic string, pos Cursor, allowed func() bool, charge func(int) bool) error {
	// 一个未确认事件是每条订阅的上限，确认位置由消费者自行保存。
	tick := time.NewTicker(heartbeat)
	defer tick.Stop()
	for {
		if err := st.Context().Err(); err != nil {
			return err
		}
		if !allowed() {
			return ErrDenied
		}
		ev, wake, err := s.history.Next(topic, pos)
		if err != nil {
			return err
		}
		if wake != nil {
			select {
			case <-st.Context().Done():
				return ErrClosed
			case <-tick.C:
				if !allowed() {
					return ErrDenied
				}
				if err := send(st, ping, nil); err != nil {
					return err
				}
			case <-wake:
			}
			continue
		}
		if !allowed() {
			return ErrDenied
		}
		if !charge(len(ev.Data)) {
			return ErrCapacity
		}
		if err = send(st, event, append(ev.Cursor.encode(), ev.Data...)); err != nil {
			return err
		}
		k, b, err := read(st)
		if err != nil {
			return err
		}
		got, err := decodeCursor(b)
		if k != ack || err != nil || got != ev.Cursor {
			return ErrInvalid
		}
		pos = got
	}
}

func (s *Server) ingest(st *quic.Stream, topic string, allowed func() bool, charge func(int) bool) error {
	src, err := s.media.begin(topic)
	if err != nil {
		return err
	}
	defer src.finish(ErrInterrupted)
	if err = send(st, ready, nil); err != nil {
		return err
	}
	for {
		k, b, err := read(st)
		if err != nil {
			return err
		}
		if !allowed() {
			return ErrDenied
		}
		switch k {
		case data:
			if !charge(len(b)) {
				return ErrCapacity
			}
			if err = src.push(b); err != nil {
				return err
			}
		case end:
			if err = expectFIN(st); err != nil {
				return err
			}
			src.finish(nil)
			return send(st, end, nil)
		default:
			return ErrInvalid
		}
	}
}

func (s *Server) relay(st *quic.Stream, topic string, allowed func() bool, charge func(int) bool) error {
	v, err := s.media.watch(topic)
	if err != nil {
		return err
	}
	defer v.close()
	if err = send(st, ready, nil); err != nil {
		return err
	}
	for {
		ctx, cancel := context.WithTimeout(st.Context(), heartbeat)
		b, err := v.next(ctx)
		cancel()
		if !allowed() {
			return ErrDenied
		}
		switch err {
		case nil:
			if !charge(len(b)) {
				return ErrCapacity
			}
			if err = send(st, data, b); err != nil {
				return err
			}
		case io.EOF:
			return send(st, end, nil)
		case context.DeadlineExceeded:
			if err = send(st, ping, nil); err != nil {
				return err
			}
		default:
			return err
		}
	}
}
