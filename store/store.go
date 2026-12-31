// Package store 在单个 bbolt 文件中原子提交 Tern 资源变更和回执。
// 一个文件只服务一个逻辑写入域，所有别名必须共用同一个 Store。
package store

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
	bolt "go.etcd.io/bbolt"
)

// Identity 应由经过验证的证书映射产生。资源按租户隔离，回执再按主体隔离。
type Identity struct {
	Tenant    string
	Principal string
}

type Options struct {
	Service string
	// MirrorPath 指向事先启用、独占且不可回滚的外部卷上的同步镜像。
	MirrorPath string
	Now        func() time.Time // 默认 time.Now，可在测试中注入
	// Authorize 为空时拒绝所有请求。所有带 Op 的请求均需原操作与历史结果读取权，
	// CHECK/SEAL 的原方法取自 Ref，SEAL 还需封存权。回调在加锁前后都可能执行，
	// 必须并发安全、仅读参数、快速返回，禁止反向调用 Store。
	Authorize func(Identity, wire.Message) bool
	// GroupCommit 允许同一个库中已排队的带 Op 请求共用同步事务。
	// 默认逐条提交。启用时每组至多 16 个请求，排队达到 128 项时返回 BUSY。
	// 事务失败会回滚整组，调用方须按原操作号恢复。
	GroupCommit bool
	// MaxDBBytes 是数据库页分配高水位。达到后仍能查回执，0 为不限制。
	MaxDBBytes int64
	// RecoveryReserveBytes 从上述高水位中留给恢复操作，非零时必须小于上限。
	// 按事务开始时的页数控制准入，不能保证磁盘剩余空间。
	RecoveryReserveBytes int64
	// 按 (tenant, principal) 分开限制普通终态（含确定性错误）和新封存。
	// 各自为 0 时不限。启用配额或恢复余量后，组提交预留 8 个 CHECK/SEAL 排队位。
	MaxReceiptsPerPrincipal uint64
	MaxSealsPerPrincipal    uint64
}

type Store struct {
	db     *bolt.DB
	opts   Options
	queue  writeQueue
	mirror *mirrorGuard
	// 只在 bbolt 写锁下访问。失败回滚到保存水位之间也不能接受旧时间。
	floor uint64
}

var (
	meta       = []byte("tern/1-d01")
	resources  = []byte("resources")
	receipts   = []byte("receipts")
	jobs       = []byte("jobs")
	serviceKey = []byte("service")
	errHistory = errors.New("tern: inconsistent store history")
)

func Open(path string, opts Options) (*Store, error) {
	if opts.Service == "" {
		return nil, errors.New("tern: empty service")
	}
	if opts.MirrorPath != "" && (opts.MaxDBBytes <= 0 || opts.MaxDBBytes > MirrorWatermark) {
		opts.MaxDBBytes = MirrorWatermark
	}
	if r := opts.RecoveryReserveBytes; r < 0 || (r > 0 && r >= opts.MaxDBBytes) {
		return nil, errors.New("tern: invalid recovery reserve for database limit")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	// 已存在的文件必须具备全部表，不能把丢失的回执表重新初始化成空表。
	_, statErr := os.Stat(path)
	create := errors.Is(statErr, os.ErrNotExist)
	if statErr != nil && !create {
		return nil, statErr
	}
	if create && opts.MirrorPath != "" {
		return nil, fmt.Errorf("%w: restore local store from mirror first", errHistory)
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, fmt.Errorf("tern: open store: %w", err)
	}
	s := &Store{db: db, opts: opts}
	if err = s.attachMirror(); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("tern: verify store history: %w", err)
	}
	run := db.View
	if create || opts.receiptLimits() {
		run = db.Update
	}
	err = run(func(tx *bolt.Tx) error {
		first, _ := tx.Cursor().First()
		initDB := create && first == nil
		for _, name := range [][]byte{meta, resources, receipts, jobs} {
			if initDB {
				if _, err := tx.CreateBucket(name); err != nil {
					return err
				}
			} else if tx.Bucket(name) == nil {
				return errHistory
			}
		}
		m := tx.Bucket(meta)
		if m.Get(mirrorKey) != nil && s.mirror == nil {
			return fmt.Errorf("%w: mirror required", errHistory)
		}
		if initDB {
			if err := m.Put(serviceKey, []byte(opts.Service)); err != nil {
				return err
			}
		} else if !bytes.Equal(m.Get(serviceKey), []byte(opts.Service)) {
			return errors.New("tern: service does not match store")
		}
		return initReceiptUsage(tx, opts)
	})
	if err == nil && s.mirror != nil && opts.receiptLimits() {
		err = s.publishMirror(0)
	}
	if err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("tern: initialize store: %w", err)
	}
	return s, nil
}

func (s *Store) Close() error {
	if g := s.mirror; g != nil {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.failed = true
		return errors.Join(s.db.Close(), g.db.Close())
	}
	return s.db.Close()
}

func status(c wire.Code) wire.Message { return wire.Message{Code: c} }

// Handle 只在事务成功提交后返回终态。调用方在返回前不能修改请求字节。
// 所有携带 Op 的请求均经过同一写事务入口，连空键的查询和封存也会串行化。
func (s *Store) Handle(id Identity, req wire.Message) wire.Message {
	if (s.mirror != nil && fileNamespace(s.opts.Service, id.Tenant)) || id.Tenant == "" || id.Principal == "" || len(id.Tenant) > 4096 || len(id.Principal) > 4096 || s.opts.Authorize == nil {
		return status(wire.Denied)
	}
	raw, err := wire.Encode(req)
	if err != nil {
		if c := wire.ErrorCode(err); c != 0 {
			return status(c)
		}
		return status(wire.Malformed)
	}
	if !req.Code.IsRequest() {
		return status(wire.Malformed)
	}
	if !s.opts.Authorize(id, req) {
		return status(wire.Denied)
	}
	if req.Code != wire.Read {
		op := &writeRequest{id: id, req: req, raw: raw}
		if s.opts.GroupCommit {
			return s.submit(op)
		}
		s.commit([]*writeRequest{op})
		return op.response
	}
	if g := s.mirror; g != nil {
		g.mu.RLock()
		defer g.mu.RUnlock()
		if !g.available() {
			return status(wire.Unavailable)
		}
	}
	var response wire.Message
	err = s.db.View(func(tx *bolt.Tx) error {
		if !s.opts.Authorize(id, req) {
			response = status(wire.Denied)
			return nil
		}
		var e error
		response, e = readValue(tx, resourceKey(id, req.Fields[wire.Target]))
		return e
	})
	if err != nil {
		return status(wire.Unavailable)
	}
	return response
}

// 每个租户名加长度前缀，后接的路径或主体可以包含任意字节而无歧义。
func resourceKey(id Identity, path []byte) []byte {
	key := binary.BigEndian.AppendUint16(nil, uint16(len(id.Tenant)))
	key = append(key, id.Tenant...)
	return append(key, path...)
}

func readValue(tx *bolt.Tx, key []byte) (wire.Message, error) {
	raw := tx.Bucket(resources).Get(key)
	if raw == nil {
		return status(wire.Missing), nil
	}
	// bbolt 的 Get 结果只在当前事务内有效。
	value, err := wire.Decode(bytes.Clone(raw))
	if err != nil || value.Code != wire.Value {
		return wire.Message{}, errHistory
	}
	return value, nil
}
