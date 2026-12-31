package store

import (
	"encoding/binary"
	"errors"
	"math"
	"sync"

	"github.com/Xiaoxusheng/ternseal/wire"
	bolt "go.etcd.io/bbolt"
)

const (
	maxGroup      = 16
	maxQueued     = 128
	recoverySlots = 8
)

type writeRequest struct {
	id       Identity
	req      wire.Message
	raw      []byte
	response wire.Message
	ready    chan []*writeRequest
}

type writeQueue struct {
	mu      sync.Mutex
	active  bool
	pending []*writeRequest
}

// 首个调用者立即提交。后续调用者等待前一组提交完成，由下一组的第一个调用者
// 接力处理已有请求。没有后台线程或攒批计时器，队列锁不覆盖存储操作与鉴权。
func (s *Store) submit(op *writeRequest) wire.Message {
	q := &s.queue
	limit := maxQueued
	if (s.opts.receiptLimits() || s.opts.RecoveryReserveBytes > 0) && op.req.Code != wire.Check && op.req.Code != wire.Seal {
		limit -= recoverySlots
	}
	q.mu.Lock()
	var group []*writeRequest
	switch {
	case !q.active:
		q.active = true
		q.mu.Unlock()
		group = []*writeRequest{op}
	case len(q.pending) >= limit:
		q.mu.Unlock()
		return status(wire.Busy)
	default:
		op.ready = make(chan []*writeRequest, 1)
		q.pending = append(q.pending, op)
		q.mu.Unlock()
		group = <-op.ready
		if group == nil {
			return op.response
		}
	}
	// 如果用户回调 panic，不能使同组等待者误收未提交结果或使后续请求永久阻塞。
	finished := false
	defer func() {
		for _, other := range group[1:] {
			if !finished {
				other.response = status(wire.Unavailable)
			}
			close(other.ready)
		}
		q.advance()
	}()
	s.commit(group)
	finished = true
	return op.response
}

func (q *writeQueue) advance() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.pending) == 0 {
		q.active = false
		return
	}
	n := min(len(q.pending), maxGroup)
	next := q.pending[:n:n]
	q.pending = q.pending[n:]
	if len(q.pending) == 0 {
		q.pending = nil
	}
	next[0].ready <- next
}

// 一组只执行一次 Update，不使用失败时可能重跑回调的 Batch。
// 同组内按入队顺序裁决，任何存储失败均不能返回本组暂存的业务结果。
// 第二个返回值明确区分已知回滚后补写成功和本地提交结果未知。
func (s *Store) commitLocal(group []*writeRequest) (uint64, bool) {
	expiry := uint64(math.MaxUint64)
	var end uint64
	err := s.db.Update(func(tx *bolt.Tx) error {
		var failure error
		for _, op := range group {
			if !s.opts.Authorize(op.id, op.req) {
				op.response = status(wire.Denied)
				continue
			}
			// 首次失败后只复核剩余请求的授权，不再读取回执或执行业务。
			if failure == nil {
				op.response, failure = s.decide(tx, op.id, op.req, op.raw, &expiry)
			}
		}
		if failure != nil {
			return failure
		}
		if expiry == math.MaxUint64 {
			return nil
		}
		var e error
		end, e = s.clock(tx)
		if e != nil {
			return e
		}
		if end >= expiry {
			return errExpired
		}
		return nil
	})
	if err == nil {
		if expiry == math.MaxUint64 {
			return 0, true
		}
		return expiry, true
	}
	// 跨期或回拨引发的整组回滚也撤销了本组的时钟水位。另行保存最大值，
	// 防止重启后旧请求重新获得执行资格。回拨和保存失败一律不报告终态。
	expired := errors.Is(err, errExpired)
	safe := expired || errors.Is(err, errClockRollback)
	if safe {
		if e := s.db.Update(func(tx *bolt.Tx) error {
			m := tx.Bucket(meta)
			return m.SetSequence(max(m.Sequence(), s.floor))
		}); e != nil {
			expired = false
			safe = false
		}
	}
	for _, op := range group {
		if op.response.Code == wire.Denied {
			continue
		}
		t := binary.BigEndian.Uint64(op.req.Fields[wire.Op])
		if expired && end >= t && end-t >= keepMS {
			op.response = status(wire.Expired)
		} else {
			op.response = status(wire.Unavailable)
		}
	}
	return 0, safe
}
