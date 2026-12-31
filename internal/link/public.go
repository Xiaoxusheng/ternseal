package link

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

// PublicOptions 的两个回调需并发安全。TLS 只返回已完整加载的配置，
// Active 对新旧连接都生效。任一检查失败都会拒绝访问。
type PublicOptions struct {
	// AllowFrom 是可选的来源网段限制。零值接受任意已验证的来源。
	AllowFrom netip.Prefix
	TLS       func() (*tls.Config, error)
	Active    func(*x509.Certificate) bool
}

type bucket struct {
	last   time.Time
	tokens float64
}

func (b *bucket) take(now time.Time, rate, n int) bool {
	burst := float64(2 * rate)
	if b.last.IsZero() {
		b.tokens = burst
	} else if now.After(b.last) {
		b.tokens = min(burst, b.tokens+now.Sub(b.last).Seconds()*float64(rate))
	}
	if now.After(b.last) {
		b.last = now
	}
	if b.tokens < float64(n) {
		return false
	}
	b.tokens -= float64(n)
	return true
}

type quota struct {
	streams, traffic bucket
	concurrent       int
	last             time.Time
}

// Guard 为单个监听器计数。先校验来源地址，再按 IPv4 或 IPv6 /64 限制握手。
// 通过双向 TLS 后按证书计数，断开后短期保留配额。
type Guard struct {
	mu      sync.Mutex
	global  bucket
	origins map[netip.Addr]*bucket
	peers   map[[32]byte]*quota
	opts    PublicOptions
}

var errLimited = errors.New("tern: capacity reached")

func (g *Guard) admit(addr net.Addr, now time.Time) bool {
	a, ok := addr.(*net.UDPAddr)
	if !ok {
		return false
	}
	ip := a.AddrPort().Addr().Unmap()
	if !ip.IsValid() || (g.opts.AllowFrom.IsValid() && !g.opts.AllowFrom.Contains(ip)) {
		return false
	}
	if ip.Is6() {
		ip = netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.global.take(now, 64, 1) {
		return false
	}
	b := g.origins[ip]
	if b == nil {
		if len(g.origins) >= 4096 {
			for k, v := range g.origins {
				if now.Sub(v.last) > time.Minute {
					delete(g.origins, k)
				}
			}
			if len(g.origins) >= 4096 {
				return false
			}
		}
		b = &bucket{}
		g.origins[ip] = b
	}
	return b.take(now, 8, 1)
}

func Prepare(tr *quic.Transport, base *tls.Config, name, alpn string, opts *PublicOptions) (*tls.Config, *Guard, error) {
	cfg, err := Credentials(base, name, alpn, true)
	if err != nil || opts == nil {
		return cfg, nil, err
	}
	if opts.TLS == nil || opts.Active == nil {
		return nil, nil, errors.New("tern: missing public credential policy")
	}
	g := &Guard{opts: *opts, origins: make(map[netip.Addr]*bucket), peers: make(map[[32]byte]*quota)}
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if hello.ServerName != name {
			return nil, errors.New("tern: unknown server name")
		}
		fresh, err := g.opts.TLS()
		if err != nil {
			return nil, err
		}
		return Credentials(fresh, name, alpn, true)
	}
	tr.VerifySourceAddress = func(net.Addr) bool { return true }
	tr.ConnContext = func(ctx context.Context, info *quic.ClientInfo) (context.Context, error) {
		if !info.AddrVerified || !g.admit(info.RemoteAddr, time.Now()) {
			return nil, errLimited
		}
		return ctx, nil
	}
	return cfg, g, nil
}

func (g *Guard) acquire(key [32]byte, now time.Time) *quota {
	g.mu.Lock()
	defer g.mu.Unlock()
	q := g.peers[key]
	if q == nil {
		if len(g.peers) >= 256 {
			for k, v := range g.peers {
				if v.concurrent == 0 && now.Sub(v.last) > time.Minute {
					delete(g.peers, k)
				}
			}
			if len(g.peers) >= 256 {
				return nil
			}
		}
		q = &quota{}
		g.peers[key] = q
	}
	if q.concurrent >= 12 {
		return nil
	}
	q.concurrent++
	q.last = now
	return q
}

// Track 的返回函数在所有流结束后调用。定期关闭已撤销的空闲会话。
func (g *Guard) Track(c *quic.Conn, peer *x509.Certificate) func() {
	if g == nil {
		return func() {}
	}
	if !g.opts.Active(peer) {
		c.CloseWithError(0x22, "denied")
		return nil
	}
	q := g.acquire(sha256.Sum256(peer.Raw), time.Now())
	if q == nil {
		c.CloseWithError(0x21, "capacity")
		return nil
	}
	ctx, cancel := context.WithCancel(c.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if !g.opts.Active(peer) {
					c.CloseWithError(0x22, "denied")
					return
				}
			}
		}
	}()
	return func() {
		cancel()
		<-done
		g.mu.Lock()
		q.concurrent--
		q.last = time.Now()
		g.mu.Unlock()
	}
}

// Allow 的 n 为负时扣除流次数，否则扣除应用载荷字节数。
func (g *Guard) Allow(peer *x509.Certificate, n int) bool {
	if g == nil {
		return true
	}
	key := sha256.Sum256(peer.Raw)
	g.mu.Lock()
	defer g.mu.Unlock()
	q := g.peers[key]
	if q == nil || q.concurrent == 0 {
		return false
	}
	now := time.Now()
	if n < 0 {
		return q.streams.take(now, 240, 1)
	}
	return q.traffic.take(now, 8<<20, n)
}
