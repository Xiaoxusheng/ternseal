package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/Xiaoxusheng/ternseal/wire"
	bolt "go.etcd.io/bbolt"
)

const (
	futureMS     = 30_000
	firstWriteMS = 300_000
	keepMS       = 86_400_000
	gcBatch      = 64
)

var (
	errExpired       = errors.New("tern: receipt would expire before commit")
	errClockRollback = fmt.Errorf("%w: clock moved backwards", errHistory)
)

// clock 在取得 bbolt 排他写事务后运行。水位与回执同步持久化。
// 只能防止相对已观察时间的回拨，不能检测人为整体恢复到旧文件。
func (s *Store) clock(tx *bolt.Tx) (uint64, error) {
	n := s.opts.Now().UnixMilli()
	m := tx.Bucket(meta)
	if n < 0 || uint64(n) < max(m.Sequence(), s.floor) {
		return 0, errClockRollback
	}
	s.floor = uint64(n)
	if uint64(n) > m.Sequence() {
		return uint64(n), m.SetSequence(uint64(n))
	}
	return uint64(n), nil
}

// 按 Op 的大端时间排序，在每次带 Op 的访问中顺便回收一小批过期项。
// 不对未过期记录做容量淘汰。空闲时无需常驻后台线程。
func collect(bucket *bolt.Bucket, now uint64) error {
	if now < keepMS {
		return nil
	}
	c := bucket.Cursor()
	for range gcBatch {
		k, _ := c.First()
		if k == nil {
			break
		}
		if len(k) < 24 {
			return errHistory
		}
		if binary.BigEndian.Uint64(k) > now-keepMS {
			break
		}
		// 删除后重新定位，避免光标跳过相邻键。
		if err := c.Delete(); err != nil {
			return err
		}
	}
	return nil
}

// 回执键为 Op[24] || tenantLen[2] || tenant || principal，service 由文件固定。
// 回执值为 targetLen[2] || target || Ref[34] || 原始响应。
func binding(req wire.Message, raw []byte) []byte {
	target := req.Fields[wire.Target]
	b := binary.BigEndian.AppendUint16(nil, uint16(len(target)))
	b = append(b, target...)
	if req.Code == wire.Check || req.Code == wire.Seal {
		return append(b, req.Fields[wire.Ref]...)
	}
	digest := sha256.Sum256(raw)
	b = binary.BigEndian.AppendUint16(b, uint16(req.Code))
	return append(b, digest[:]...)
}

func replay(req wire.Message, stored, want []byte) (wire.Message, error) {
	if len(stored) < 2 {
		return wire.Message{}, errHistory
	}
	n := int(binary.BigEndian.Uint16(stored)) + 2 + 34
	if n+12 > len(stored) {
		return wire.Message{}, errHistory
	}
	if !bytes.Equal(stored[:n], want) {
		return status(wire.Conflict), nil
	}
	result, err := wire.Decode(bytes.Clone(stored[n:]))
	if err != nil || result.Code == wire.Unseen || result.Code.IsAttemptError() || wire.ValidateResponse(req, result) != nil {
		return wire.Message{}, errHistory
	}
	return result, nil
}

func (s *Store) decide(tx *bolt.Tx, id Identity, req wire.Message, raw []byte, expiry *uint64) (wire.Message, error) {
	now, err := s.clock(tx)
	if err != nil {
		return wire.Message{}, err
	}
	log := tx.Bucket(receipts)
	if err = collect(log, now); err != nil {
		return wire.Message{}, err
	}
	op := req.Fields[wire.Op]
	t := binary.BigEndian.Uint64(op)
	// now 源自非负 int64。先限制不可信的 t，再计算回执到期时间。
	if t > now+futureMS {
		return status(wire.Early), nil
	}
	if now >= t && now-t >= keepMS {
		return status(wire.Expired), nil
	}

	key := append(bytes.Clone(op), resourceKey(id, []byte(id.Principal))...)
	prefix := binding(req, raw)
	if stored := log.Get(key); stored != nil {
		return replay(req, stored, prefix)
	}
	if req.Code == wire.Check {
		return status(wire.Unseen), nil
	}
	if s.opts.MaxDBBytes > 0 && tx.Size() >= s.opts.MaxDBBytes {
		return status(wire.Busy), nil
	}
	resp := status(wire.Sealed)
	if req.Code != wire.Seal {
		if now >= t && now-t >= firstWriteMS {
			return status(wire.Expired), nil
		}
		resp, err = apply(tx, id, req)
		if err != nil {
			return wire.Message{}, err
		}
	}
	encoded, err := wire.Encode(resp)
	if err != nil {
		return wire.Message{}, err
	}
	if err = log.Put(key, append(prefix, encoded...)); err != nil {
		return wire.Message{}, err
	}
	// 只有本事务新增的回执受提交时限约束。整组完成后再统一采样时钟。
	*expiry = min(*expiry, t+keepMS)
	return resp, nil
}
