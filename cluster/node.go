package cluster

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/netip"
	"sync"
	"time"

	tern "github.com/Xiaoxusheng/ternseal"
	"github.com/Xiaoxusheng/ternseal/internal/clusterpki"
	"github.com/Xiaoxusheng/ternseal/store"
	"github.com/Xiaoxusheng/ternseal/wire"
	"github.com/hashicorp/raft"
	raftbolt "github.com/hashicorp/raft-boltdb/v2"
)

// Options 只控制应用入口。Raft 必须位于受控私网或 VPN。
type Options struct {
	Public    bool
	AllowFrom netip.Prefix
}

// Node 管理一个持久投票者及其 QUIC 入口。一个目录只允许一个活跃实例。
type Node struct {
	cfg       config
	db        *raftbolt.BoltStore
	machine   *stateMachine
	raft      *raft.Raft
	transport *raft.NetworkTransport
	peers     *peerStream
	server    *tern.Server
	propose   sync.Mutex
	cancel    context.CancelFunc
	done      chan struct{}
	err       error
}

// Start 只打开已由 Init 引导的节点。丢失日志时不得自动创建另一套集群。
func Start(dir string, opts Options) (*Node, error) {
	c, err := loadConfig(dir, opts.Public)
	if err != nil {
		return nil, err
	}
	if c.ID == "client" || opts.AllowFrom.IsValid() && (!opts.Public || opts.AllowFrom != opts.AllowFrom.Masked() || opts.AllowFrom.Addr().Is4In6()) {
		return nil, errConfig
	}
	peerTLS, err := clusterpki.Peer(dir, c.ID)
	if err != nil {
		return nil, err
	}
	appTLS, err := clusterpki.Server(dir)
	if err != nil {
		return nil, err
	}
	n := &Node{cfg: c, done: make(chan struct{})}
	if n.db, err = openLog(dir, false); err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = n.shutdown()
		}
	}()
	snapshots, err := history(dir, c, n.db)
	if err != nil {
		return nil, err
	}
	if n.machine, err = newFSM(dir, "tern-cluster-"+c.Group); err != nil {
		return nil, err
	}
	if n.peers, err = listenPeers(c, peerTLS); err != nil {
		return nil, err
	}
	transportTimeout := 3 * time.Second
	if c.WideArea {
		transportTimeout = 6 * time.Second
	}
	n.transport = raft.NewNetworkTransport(n.peers, 3, transportTimeout, io.Discard)
	if n.raft, err = raft.NewRaft(c.raftConfig(), n.machine, n.db, n.db, snapshots, n.transport); err != nil {
		return nil, err
	}
	if n.machine.failed() {
		return nil, errState
	}
	if opts.Public {
		n.server, err = tern.ListenPublic(c.local().App, clusterpki.Host, appTLS, n.handle, tern.PublicOptions{
			AllowFrom: opts.AllowFrom,
			TLS:       func() (*tls.Config, error) { return appTLS.Clone(), nil },
			Active:    activeClient,
		})
	} else {
		n.server, err = tern.Listen(c.local().App, clusterpki.Host, appTLS, n.handle)
	}
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	n.cancel = cancel
	ok = true
	go n.run(ctx)
	return n, nil
}

func (n *Node) run(ctx context.Context) {
	defer close(n.done)
	defer n.cancel()
	served := make(chan error, 1)
	go func() { served <- n.server.Serve(ctx) }()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err := <-served:
			n.err = errors.Join(n.err, err, n.shutdown())
			return
		case <-ctx.Done():
			// Serve 要等待处理器退出。先中断未决的 Apply 和 Barrier，再释放状态机和日志。
			stopping := n.raft.Shutdown()
			n.err = errors.Join(n.err, <-served, stopping.Error(), n.release())
			return
		case <-tick.C:
			if n.machine.failed() || n.raft.State() == raft.Shutdown {
				n.err = errState
				n.cancel()
			}
		}
	}
}

func (n *Node) shutdown() error {
	var err error
	if n.raft != nil {
		err = n.raft.Shutdown().Error()
	}
	return errors.Join(err, n.release())
}

func (n *Node) release() error {
	var err error
	if n.transport != nil {
		err = errors.Join(err, n.transport.Close())
	}
	if n.machine != nil {
		err = errors.Join(err, n.machine.Close())
	}
	return errors.Join(err, n.db.Close())
}

// Done 在节点退出且资源释放后关闭，使用 Close 取得退出原因。
func (n *Node) Done() <-chan struct{} { return n.done }
func (n *Node) Close() error          { n.cancel(); <-n.done; return n.err }
func (n *Node) ID() string            { return n.cfg.ID }

// IsLeader 是本机观察的角色，仅用于展示。请求本身还必须经过多数派确认。
func (n *Node) IsLeader() bool { return !n.machine.failed() && n.raft.State() == raft.Leader }

func activeClient(p *x509.Certificate) bool {
	now := time.Now()
	return p != nil && len(p.DNSNames) == 1 && p.DNSNames[0] == clusterpki.ClientName && !now.Before(p.NotBefore) && now.Before(p.NotAfter)
}

func (n *Node) handle(ctx context.Context, p *x509.Certificate, req wire.Message) wire.Message {
	unavailable := wire.Message{Code: wire.Unavailable}
	if !activeClient(p) {
		return wire.Message{Code: wire.Denied}
	}
	if !n.IsLeader() || ctx.Err() != nil {
		return unavailable
	}
	id := store.Identity{Tenant: "cluster", Principal: clusterpki.ClientName}
	if req.Code == wire.Read {
		// Barrier 本身需落入多数派日志并等待前序命令应用，不能只看本地 leader 标记。
		if n.raft.Barrier(time.Second).Error() != nil || ctx.Err() != nil || !n.IsLeader() {
			return unavailable
		}
		return n.machine.read(id, req)
	}
	// 操作号查询和封存也走同一条复制日志。仅串行化时间采样和入队，允许并发等待提交。
	n.propose.Lock()
	if ctx.Err() != nil || !n.IsLeader() {
		n.propose.Unlock()
		return unavailable
	}
	data, err := encodeCommand(id, req, time.Now())
	if err != nil {
		n.propose.Unlock()
		return wire.Message{Code: wire.Malformed}
	}
	future := n.raft.Apply(data, time.Second)
	n.propose.Unlock()
	if future.Error() != nil || n.machine.failed() || ctx.Err() != nil {
		return unavailable
	}
	out, ok := future.Response().(wire.Message)
	if !ok {
		return unavailable
	}
	return out
}
