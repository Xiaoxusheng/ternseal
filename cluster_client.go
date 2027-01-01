package tern

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
)

// ErrNoLeader 表示在本轮探测期限内未找到能够确认读请求的节点。
var ErrNoLeader = errors.New("tern: no available cluster leader")
var errProbeDenied = errors.New("tern: cluster probe denied")
var errClusterIdentity = errors.New("tern: cluster identity changed")

// 只缓存一个经验证的主节点。切换时只有一个请求负责重新探测，其他请求可独立取消等待。
type clusterClient struct {
	addresses           []string
	discovery, exchange time.Duration
	cfg                 *tls.Config
	scope               [32]byte
	leader              atomic.Pointer[Client]
	gate                chan struct{}
	lifetime            context.Context
	cancel              context.CancelFunc
}

// DialCluster 连接同一写入域的三个固定 IP:port。每个节点必须使用相同的专用信任根、
// 服务名和主体映射，且仅主节点在多数派确认后才能成功响应 READ /。
// 发现流程只使用配置中的地址，不接受重定向。替换地址、签发根或客户端证书会改变票号作用域。
func DialCluster(ctx context.Context, addresses []string, cfg *tls.Config) (*Client, error) {
	return DialClusterWithOptions(ctx, addresses, cfg, ClusterDialOptions{})
}

// ClusterDialOptions 控制发现主节点和单次交换的最长等待时间。
type ClusterDialOptions struct {
	WideArea bool
}

// DialClusterWithOptions 在高延迟链路上允许更长的探主和读写时间。调用方截止时间始终优先。
func DialClusterWithOptions(ctx context.Context, addresses []string, cfg *tls.Config, opts ClusterDialOptions) (*Client, error) {
	if cfg == nil || cfg.RootCAs == nil {
		return nil, errors.New("tern: explicit cluster TLS trust required")
	}
	if _, err := credentials(cfg, cfg.ServerName, false); err != nil {
		return nil, err
	}
	if len(addresses) != 3 {
		return nil, errors.New("tern: expected three cluster endpoints")
	}
	addrs := slices.Clone(addresses)
	for i, addr := range addrs {
		ep, err := netip.ParseAddrPort(addr)
		ip := ep.Addr()
		if err != nil || ip.Zone() != "" || ip.Is4In6() || (!ip.IsLoopback() && !ip.IsGlobalUnicast()) || ep.Port() == 0 {
			return nil, errors.New("tern: cluster members require unicast IP addresses and nonzero ports")
		}
		addrs[i] = ep.String()
	}
	slices.Sort(addrs)
	if addrs[0] == addrs[1] || addrs[1] == addrs[2] {
		return nil, errors.New("tern: duplicate cluster endpoint")
	}
	g := &clusterClient{addresses: addrs, cfg: cfg.Clone(), gate: make(chan struct{}, 1)}
	g.discovery, g.exchange = 8*time.Second, 3*time.Second
	if opts.WideArea {
		g.discovery, g.exchange = 24*time.Second, 6*time.Second
	}
	g.lifetime, g.cancel = context.WithCancel(context.Background())
	if _, err := g.current(ctx); err != nil {
		g.close()
		return nil, err
	}
	return &Client{cluster: g, scope: g.scope}, nil
}

func (g *clusterClient) close() error {
	g.cancel()
	// 等待正在进行的探测结束，避免 Close 返回后又装入新连接。
	g.gate <- struct{}{}
	defer func() { <-g.gate }()
	if prev := g.leader.Swap(nil); prev != nil {
		return prev.Close()
	}
	return nil
}

func (g *clusterClient) current(ctx context.Context) (*Client, error) {
	if g.lifetime.Err() != nil {
		return nil, net.ErrClosed
	}
	if c := g.leader.Load(); c != nil {
		return c, nil
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-g.lifetime.Done():
		return nil, net.ErrClosed
	case g.gate <- struct{}{}:
	}
	defer func() { <-g.gate }()
	if c := g.leader.Load(); c != nil {
		return c, nil
	}
	if g.lifetime.Err() != nil {
		return nil, net.ErrClosed
	}
	probe, cancel := context.WithTimeout(ctx, g.discovery)
	defer cancel()
	stop := context.AfterFunc(g.lifetime, cancel)
	defer stop()
	target := "cluster/v1\x00" + strings.Join(g.addresses, "\x00")
	for pass := 0; probe.Err() == nil; pass++ {
		// 首轮快速跳过故障端点，后续给跨区握手和多数派读屏障更长的时间。
		budget := time.Second
		if pass > 0 && g.discovery > 8*time.Second {
			budget = 4 * time.Second
		}
		for _, addr := range g.addresses {
			if probe.Err() != nil {
				break
			}
			attempt, done := context.WithTimeout(probe, budget)
			c, err := Dial(attempt, addr, g.cfg)
			if err != nil {
				done()
				continue
			}
			scope := c.identityScope(target)
			if g.scope != ([32]byte{}) && g.scope != scope {
				done()
				c.Close()
				return nil, errClusterIdentity
			}
			reply, err := c.Read(attempt, "/")
			done()
			if err == nil && (reply.Code == wire.Value || reply.Code == wire.Missing) && probe.Err() == nil {
				if g.scope == ([32]byte{}) {
					g.scope = scope
				}
				g.leader.Store(c)
				return c, nil
			}
			c.Close()
			if err == nil && reply.Code == wire.Denied {
				return nil, errProbeDenied
			}
		}
		select {
		case <-probe.Done():
		case <-time.After(250 * time.Millisecond):
		}
	}
	if g.lifetime.Err() != nil {
		return nil, net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, ErrNoLeader
}

// 只发一次应用请求。旧连接上的并发请求即使丢了响应也按相同操作号恢复。
func (g *clusterClient) once(ctx context.Context, req wire.Message) (wire.Message, error) {
	c, err := g.current(ctx)
	if errors.Is(err, errProbeDenied) {
		return wire.Message{Code: wire.Denied}, nil
	}
	if err != nil {
		return wire.Message{}, err
	}
	attempt, cancel := context.WithTimeout(ctx, g.exchange)
	defer cancel()
	out, err := c.RoundTrip(attempt, req)
	if (err != nil && ctx.Err() == nil || out.Code == wire.Unavailable) && g.leader.CompareAndSwap(c, nil) {
		c.Close()
	}
	return out, err
}

// QUIC 连接关闭也可能包装 net.ErrClosed。只有整个客户端关闭才阻止断线切换。
func (g *clusterClient) terminal(err error) bool {
	return g.lifetime.Err() != nil || errors.Is(err, ErrNoLeader) || errors.Is(err, errClusterIdentity)
}

func (g *clusterClient) roundTrip(ctx context.Context, req wire.Message) (wire.Message, error) {
	if !req.Code.IsRequest() {
		return wire.Message{}, errors.New("tern: not a request")
	}
	if _, err := wire.Encode(req); err != nil {
		return wire.Message{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, maxDuration)
	defer cancel()
	write := req.Code >= wire.Put && req.Code <= wire.Call
	next := req
	for i := 0; ; i++ {
		res, err := g.once(ctx, next)
		if ctx.Err() != nil {
			return wire.Message{}, ctx.Err()
		}
		if err != nil && g.terminal(err) {
			return wire.Message{}, err
		}
		if err == nil && res.Code != wire.Unavailable {
			if next.Code == wire.Check && write {
				if res.Code == wire.Unseen {
					next = req
					continue
				}
				if err = wire.ValidateResponse(req, res); err != nil {
					return wire.Message{}, err
				}
			}
			return res, nil
		}
		if i >= 4 {
			return res, err
		}
		if write {
			next, err = Reference(req, wire.Check)
			if err != nil {
				return wire.Message{}, err
			}
		}
	}
}
