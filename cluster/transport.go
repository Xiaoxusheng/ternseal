package cluster

import (
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/Xiaoxusheng/ternseal/internal/clusterpki"
	"github.com/hashicorp/raft"
)

// Raft 只在固定的三个私网地址之间传输。应用客户端不能借此提交日志。
type peerStream struct {
	net.Listener
	cfg     *tls.Config
	members config
	mu      sync.Mutex
	closed  bool
	active  map[*peerSocket]struct{}
}

type peerSocket struct {
	net.Conn
	stream *peerStream
}

func (p *peerSocket) Close() error {
	s := p.stream
	s.mu.Lock()
	delete(s.active, p)
	s.mu.Unlock()
	return p.Conn.Close()
}

func (s *peerStream) track(conn net.Conn) (net.Conn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || len(s.active) >= 48 {
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	p := &peerSocket{conn, s}
	s.active[p] = struct{}{}
	return p, nil
}

func (s *peerStream) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	err := s.Listener.Close()
	// 包含仍被连接池复用的双向连接，停机后不留持久 TCP 会话。
	for p := range s.active {
		_ = p.Conn.Close()
	}
	return err
}

func listenPeers(c config, cfg *tls.Config) (*peerStream, error) {
	l, err := net.Listen("tcp", c.local().Peer)
	if err != nil {
		return nil, err
	}
	cfg = cfg.Clone()
	cfg.NextProtos = []string{"tern-raft/1-" + c.Group}
	prior := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.NegotiatedProtocol != cfg.NextProtos[0] {
			return errConfig
		}
		return prior(cs)
	}
	return &peerStream{Listener: l, cfg: cfg, members: c, active: make(map[*peerSocket]struct{})}, nil
}

func (s *peerStream) Dial(target raft.ServerAddress, timeout time.Duration) (net.Conn, error) {
	for i, m := range s.members.Members {
		if m.Peer != string(target) || nodeID(i) == s.members.ID {
			continue
		}
		local := netip.MustParseAddrPort(s.members.local().Peer).Addr()
		cfg := s.cfg.Clone()
		cfg.ServerName = clusterpki.PeerName(nodeID(i))
		d := &net.Dialer{Timeout: timeout, LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(local, 0))}
		conn, err := tls.DialWithDialer(d, "tcp", m.Peer, cfg)
		if err != nil {
			return nil, err
		}
		return s.track(conn)
	}
	return nil, errors.New("tern: unknown voter")
}

func (s *peerStream) Accept() (net.Conn, error) {
	for {
		conn, err := s.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ip := conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
		allowed := false
		for i, m := range s.members.Members {
			if nodeID(i) != s.members.ID && netip.MustParseAddrPort(m.Peer).Addr() == ip {
				allowed = true
				break
			}
		}
		if !allowed {
			_ = conn.Close()
			continue
		}
		socket, err := s.track(conn)
		if err != nil {
			return nil, err
		}
		secure := tls.Server(socket, s.cfg)
		handshake := 2 * time.Second
		if s.members.WideArea {
			handshake = 5 * time.Second
		}
		_ = conn.SetDeadline(time.Now().Add(handshake))
		if secure.Handshake() == nil {
			id := secure.ConnectionState().PeerCertificates[0].Subject.SerialNumber
			for i, m := range s.members.Members {
				if nodeID(i) == id && netip.MustParseAddrPort(m.Peer).Addr() == ip {
					_ = conn.SetDeadline(time.Time{})
					return secure, nil
				}
			}
		}
		_ = socket.Close()
	}
}
