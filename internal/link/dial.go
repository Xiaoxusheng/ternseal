package link

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/quic-go/quic-go"
)

// Dial 为名称地址重新查询 DNS，交替尝试两种地址族，始终验证同一 TLS 身份。
// 只在完整握手后选出一个连接，不并发发送业务请求。
func Dial(ctx context.Context, addr string, tc *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !usable(ip) {
			return nil, errors.New("tern: invalid target address")
		}
		return dialIP(ctx, addr, tc, cfg)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	targets := candidates(ips)
	if len(targets) == 0 {
		return nil, errors.New("tern: no usable addresses")
	}
	type result struct {
		c   *quic.Conn
		err error
	}
	attempts, cancel := context.WithCancel(ctx)
	defer cancel()
	replies := make(chan result)
	for i, ip := range targets {
		go func() {
			if i > 0 {
				timer := time.NewTimer(time.Duration(i) * 300 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-attempts.Done():
					return
				case <-timer.C:
				}
			}
			c, e := dialIP(attempts, net.JoinHostPort(ip.String(), port), tc.Clone(), cfg.Clone())
			select {
			case replies <- result{c, e}:
			case <-attempts.Done():
				if c != nil {
					c.CloseWithError(0, "")
				}
			}
		}()
	}
	var failures []error
	for range targets {
		select {
		case r := <-replies:
			if r.err == nil {
				return r.c, nil
			}
			failures = append(failures, r.err)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return nil, errors.Join(failures...)
}

func usable(ip netip.Addr) bool {
	return ip.Zone() == "" && !ip.Is4In6() && (ip.IsLoopback() || ip.IsGlobalUnicast())
}

func candidates(ips []netip.Addr) []netip.Addr {
	var v4, v6 []netip.Addr
	seen := map[netip.Addr]bool{}
	var first6 bool
	for _, ip := range ips {
		if !usable(ip) || seen[ip] {
			continue
		}
		if len(seen) == 0 {
			first6 = ip.Is6()
		}
		seen[ip] = true
		if ip.Is4() {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	if first6 {
		v4, v6 = v6, v4
	}
	var result []netip.Addr
	for i := 0; i < 4 && len(result) < 4; i++ {
		for _, family := range [][]netip.Addr{v4, v6} {
			if i < len(family) && len(result) < 4 {
				result = append(result, family[i])
			}
		}
	}
	return result
}

type sourceKey struct{}

// WithLocalAddr 为本次拨号和通过同一上下文发起的重连指定本机网卡地址。
func WithLocalAddr(ctx context.Context, ip netip.Addr) context.Context {
	return context.WithValue(ctx, sourceKey{}, ip)
}

func dialIP(ctx context.Context, addr string, tc *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
	ip, ok := ctx.Value(sourceKey{}).(netip.Addr)
	if !ok {
		return quic.DialAddr(ctx, addr, tc, cfg)
	}
	peer, err := netip.ParseAddrPort(addr)
	if err != nil || !usable(ip) || ip.Is4() != peer.Addr().Is4() {
		return nil, errors.New("tern: local address family mismatch")
	}
	sock, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)))
	if err != nil {
		return nil, err
	}
	c, err := quic.Dial(ctx, sock, net.UDPAddrFromAddrPort(peer), tc, cfg)
	if err != nil {
		sock.Close()
		return nil, err
	}
	context.AfterFunc(c.Context(), func() { sock.Close() })
	return c, nil
}
