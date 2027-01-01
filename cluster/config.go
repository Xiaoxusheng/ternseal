// Package cluster 为普通 Tern 请求提供三个固定投票节点的自动故障切换。
package cluster

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	tern "github.com/Xiaoxusheng/ternseal"
	"github.com/Xiaoxusheng/ternseal/internal/clusterpki"
	"github.com/hashicorp/raft"
	raftbolt "github.com/hashicorp/raft-boltdb/v2"
	bolt "go.etcd.io/bbolt"
)

const configName = "cluster.json"
const logName = "raft.db"

var bindingKey = []byte("tern-cluster-v1")
var errConfig = errors.New("tern: invalid or mismatched cluster configuration")
var errState = errors.New("tern: incomplete cluster history, keep node offline")

// Member 的地址是固定的 IP:端口。应用走 UDP，Raft 走私网 TCP。
type Member struct {
	App  string `json:"app"`
	Peer string `json:"peer"`
}

type config struct {
	Version  int     `json:"version"`
	ID       string  `json:"id"`
	Group    string  `json:"group"`
	Members  members `json:"members"`
	WideArea bool    `json:"wide_area,omitempty"`
}

// encoding/json 解码到定长数组会静默丢弃多余成员，必须显式验证数量。
type members [3]Member

func (m *members) UnmarshalJSON(data []byte) error {
	var list []Member
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&list); err != nil || len(list) != len(m) {
		return errConfig
	}
	copy(m[:], list)
	return nil
}

func nodeID(i int) string { return fmt.Sprintf("n%d", i+1) }

func (c config) local() Member {
	for i, m := range c.Members {
		if c.ID == nodeID(i) {
			return m
		}
	}
	return Member{}
}

func (c config) validate(public bool) error {
	if c.Version != 1 || c.ID != "client" && c.local().Peer == "" {
		return errConfig
	}
	for _, app := range []bool{true, false} {
		seen := map[netip.AddrPort]bool{}
		for _, m := range c.Members {
			raw := m.Peer
			if app {
				raw = m.App
			}
			a, err := netip.ParseAddrPort(raw)
			ip := a.Addr()
			if err != nil || a.Port() == 0 || raw != a.String() || ip.Zone() != "" || ip.Is4In6() || seen[a] {
				return fmt.Errorf("%w: require three distinct canonical unicast addresses per transport", errConfig)
			}
			if !ip.IsPrivate() && !ip.IsLoopback() && !(app && public && ip.IsGlobalUnicast()) {
				return fmt.Errorf("%w: peer addresses must be private, public application addresses require explicit opt-in", errConfig)
			}
			seen[a] = true
		}
	}
	return nil
}

func (c config) groupID(dir string) (string, error) {
	ca, err := os.ReadFile(filepath.Join(dir, "app-ca.crt"))
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(c.Members)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write(ca)
	h.Write(data)
	if c.WideArea {
		h.Write([]byte("/wan-v1"))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func loadConfig(dir string, public bool) (config, error) {
	var c config
	f, err := os.Open(filepath.Join(dir, configName))
	if err != nil {
		return c, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(data) > 8192 {
		return c, errConfig
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil || dec.Decode(new(any)) != io.EOF {
		return c, errConfig
	}
	if err := c.validate(public); err != nil {
		return c, err
	}
	group, err := c.groupID(dir)
	if err != nil || group != c.Group {
		return c, errConfig
	}
	return c, nil
}

func (c config) voters() raft.Configuration {
	var peers raft.Configuration
	for i, m := range c.Members {
		peers.Servers = append(peers.Servers, raft.Server{Suffrage: raft.Voter, ID: raft.ServerID(nodeID(i)), Address: raft.ServerAddress(m.Peer)})
	}
	return peers
}

func (c config) raftConfig() *raft.Config {
	r := raft.DefaultConfig()
	if c.WideArea {
		// 高延迟链路需给心跳、投票与新连接握手留出时间。读写仍然依赖多数确认。
		r.HeartbeatTimeout = 3 * time.Second
		r.ElectionTimeout = 3 * time.Second
		r.LeaderLeaseTimeout = 2 * time.Second
	}
	r.LocalID = raft.ServerID(c.ID)
	r.LogOutput = io.Discard
	r.MaxAppendEntries = 8
	r.TrailingLogs = 128
	r.SnapshotThreshold = 512
	r.SnapshotInterval = 30 * time.Second
	return r
}

func openLog(dir string, create bool) (*raftbolt.BoltStore, error) {
	// 新集群初始化和节点重启严格分离。丢失目录或日志时禁止自动引导空节点。
	o := &bolt.Options{Timeout: time.Second, OpenFile: func(name string, flags int, mode os.FileMode) (*os.File, error) {
		if create {
			flags |= os.O_CREATE | os.O_EXCL
		} else {
			flags &^= os.O_CREATE
		}
		f, err := os.OpenFile(name, flags, mode)
		if err != nil {
			return nil, err
		}
		stat, err := f.Stat()
		if err != nil || !stat.Mode().IsRegular() || !create && stat.Size() == 0 {
			_ = f.Close()
			return nil, errors.Join(err, errState)
		}
		return f, nil
	}}
	return raftbolt.New(raftbolt.Options{Path: filepath.Join(dir, logName), BoltOptions: o})
}

func (c config) bind() []byte { return []byte(c.ID + "/" + c.Group) }

func (c config) seed(dir string) (err error) {
	db, err := openLog(dir, true)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	snapshots, err := raft.NewFileSnapshotStore(dir, 2, io.Discard)
	if err != nil {
		return err
	}
	_, transport := raft.NewInmemTransport(raft.ServerAddress(c.local().Peer))
	defer transport.Close()
	if err = raft.BootstrapCluster(c.raftConfig(), db, db, snapshots, transport, c.voters()); err != nil {
		return err
	}
	return db.Set(bindingKey, c.bind())
}

// Init 仅离线执行一次，生成三个独立的服务端目录和一个客户端目录。
// root 必须是新路径。初始化失败时不得部署任何不完整的子目录。
func Init(root string, members [3]Member, public bool) error {
	return InitWithOptions(root, members, InitOptions{Public: public})
}

// InitOptions 在离线初始化时统一设置节点和客户端的时间预算。WideArea 不开放公网端口。
type InitOptions struct {
	Public   bool
	WideArea bool
}

// InitWithOptions 和 Init 一样仅可创建新集群，不能用于修改现有目录。
func InitWithOptions(root string, members [3]Member, opts InitOptions) error {
	c := config{Version: 1, ID: "client", Members: members, WideArea: opts.WideArea}
	if err := c.validate(opts.Public); err != nil {
		return err
	}
	if err := os.Mkdir(root, 0700); err != nil {
		return err
	}
	if err := clusterpki.Generate(root); err != nil {
		return err
	}
	group, err := c.groupID(filepath.Join(root, "client"))
	if err != nil {
		return err
	}
	c.Group = group
	for _, id := range []string{"n1", "n2", "n3", "client"} {
		c.ID = id
		dir := filepath.Join(root, id)
		if id != "client" {
			if err = c.seed(dir); err != nil {
				return err
			}
		}
		data, err := json.MarshalIndent(c, "", "  ")
		if err != nil {
			return err
		}
		f, err := os.OpenFile(filepath.Join(dir, configName), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, err = f.Write(append(data, '\n'))
		if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
			return err
		}
	}
	return nil
}

// ValidateClient 允许在离线查看本地票号前校验目录角色。
func ValidateClient(dir string, public bool) error {
	c, err := loadConfig(dir, public)
	if err != nil {
		return err
	}
	if c.ID != "client" {
		return errConfig
	}
	return nil
}

// Dial 读取独立客户端目录，仅在原有三个入口和同一信任域之间切换。
func Dial(ctx context.Context, dir string, public bool) (*tern.Client, error) {
	c, err := loadConfig(dir, public)
	if err != nil {
		return nil, err
	}
	if c.ID != "client" {
		return nil, errConfig
	}
	cfg, err := clusterpki.Client(dir)
	if err != nil {
		return nil, err
	}
	var apps []string
	for _, m := range c.Members {
		apps = append(apps, m.App)
	}
	return tern.DialClusterWithOptions(ctx, apps, cfg, tern.ClusterDialOptions{WideArea: c.WideArea})
}
