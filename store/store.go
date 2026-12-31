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
	Now     func() time.Time // 默认 time.Now，可在测试中注入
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
}

type Store struct {
	db    *bolt.DB
	opts  Options
	queue writeQueue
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
	if opts.Now == nil {
		opts.Now = time.Now
	}
	// 已存在的文件必须具备全部表，不能把丢失的回执表重新初始化成空表。
	_, statErr := os.Stat(path)
	create := errors.Is(statErr, os.ErrNotExist)
	if statErr != nil && !create {
		return nil, statErr
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, fmt.Errorf("tern: open store: %w", err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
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
		if initDB {
			return m.Put(serviceKey, []byte(opts.Service))
		}
		if !bytes.Equal(m.Get(serviceKey), []byte(opts.Service)) {
			return errors.New("tern: service does not match store")
		}
		return nil
	})
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("tern: initialize store: %w", err)
	}
	return &Store{db: db, opts: opts}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func status(c wire.Code) wire.Message { return wire.Message{Code: c} }

// Handle 只在事务成功提交后返回终态。调用方在返回前不能修改请求字节。
// 所有携带 Op 的请求均经过同一写事务入口，连空键的查询和封存也会串行化。
func (s *Store) Handle(id Identity, req wire.Message) wire.Message {
	if id.Tenant == "" || id.Principal == "" || len(id.Tenant) > 4096 || len(id.Principal) > 4096 || s.opts.Authorize == nil {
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
