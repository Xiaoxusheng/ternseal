package store

import (
	"encoding/binary"
	"math"

	"github.com/Xiaoxusheng/ternseal/wire"
	bolt "go.etcd.io/bbolt"
)

// 可丢弃的派生索引。键复用回执键中的租户与主体，值为两个大端 uint64。
var receiptUsage = []byte("receipt-usage-v1")

type receiptCounts struct {
	ordinary uint64
	seals    uint64
}

func (o Options) receiptLimits() bool {
	return o.MaxReceiptsPerPrincipal != 0 || o.MaxSealsPerPrincipal != 0
}

// 启用计数配额时只在打开库时扫描一次。这样旧库以及由未启用配额的
// 进程写过的库都以原始回执为准，之后增删只在同一事务内更新相关主体。
func initReceiptUsage(tx *bolt.Tx, opts Options) error {
	if !opts.receiptLimits() {
		return nil
	}
	usage, err := tx.CreateBucketIfNotExists(receiptUsage)
	if err != nil {
		return err
	}
	// 临时空间与主体数相关。已有索引一致时不写任何键。
	changes := make(map[string]receiptCounts)
	err = tx.Bucket(receipts).ForEach(func(k, v []byte) error {
		seal, err := storedSeal(k, v)
		if err != nil {
			return err
		}
		key := string(k[24:])
		c := changes[key]
		if seal {
			c.seals++
		} else {
			c.ordinary++
		}
		changes[key] = c
		return nil
	})
	if err != nil {
		return err
	}
	err = usage.ForEach(func(k, v []byte) error {
		if v == nil {
			return errHistory
		}
		key := string(k)
		if want, ok := changes[key]; !ok {
			changes[key] = receiptCounts{}
		} else if got, err := decodeCounts(v); err == nil && got == want {
			delete(changes, key)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for key, counts := range changes {
		if err := counts.save(usage, []byte(key)); err != nil {
			return err
		}
	}
	return nil
}

func decodeCounts(v []byte) (receiptCounts, error) {
	if v == nil {
		return receiptCounts{}, nil
	}
	if len(v) != 16 {
		return receiptCounts{}, errHistory
	}
	return receiptCounts{binary.BigEndian.Uint64(v), binary.BigEndian.Uint64(v[8:])}, nil
}

func (c receiptCounts) full(opts Options, seal bool) bool {
	if seal {
		return opts.MaxSealsPerPrincipal != 0 && c.seals >= opts.MaxSealsPerPrincipal
	}
	return opts.MaxReceiptsPerPrincipal != 0 && c.ordinary >= opts.MaxReceiptsPerPrincipal
}

func (c receiptCounts) update(usage *bolt.Bucket, principal []byte, seal, add bool) error {
	n := &c.ordinary
	if seal {
		n = &c.seals
	}
	if add {
		if *n == math.MaxUint64 {
			return errHistory
		}
		*n++
	} else {
		if *n == 0 {
			return errHistory
		}
		*n--
	}
	return c.save(usage, principal)
}

func (c receiptCounts) save(usage *bolt.Bucket, principal []byte) error {
	if c == (receiptCounts{}) {
		return usage.Delete(principal)
	}
	v := make([]byte, 16)
	binary.BigEndian.PutUint64(v, c.ordinary)
	binary.BigEndian.PutUint64(v[8:], c.seals)
	return usage.Put(principal, v)
}

// 重建与回收时没有原请求。由存储的响应判定是否为封存，不能按 Ref
// 中的原方法推断，否则被 SEAL 截止的写入会错误占用普通配额。
func storedSeal(k, v []byte) (bool, error) {
	if len(k) < 28 || len(v) < 2 {
		return false, errHistory
	}
	principal := k[24:]
	tenantLen := int(binary.BigEndian.Uint16(principal))
	nameLen := len(principal) - 2 - tenantLen
	n := 2 + int(binary.BigEndian.Uint16(v)) + 34
	if tenantLen == 0 || tenantLen > 4096 || nameLen < 1 || nameLen > 4096 || n+wire.HeaderSize > len(v) {
		return false, errHistory
	}
	resp, err := wire.Decode(v[n:])
	check := wire.Message{Code: wire.Check, Fields: map[byte][]byte{wire.Ref: v[n-34 : n]}}
	if err != nil || resp.Code.IsAttemptError() || resp.Code == wire.Unseen || wire.ValidateResponse(check, resp) != nil {
		return false, errHistory
	}
	return resp.Code == wire.Sealed, nil
}

func releaseReceipt(usage *bolt.Bucket, k, v []byte) error {
	seal, err := storedSeal(k, v)
	if err != nil {
		return err
	}
	principal := k[24:]
	c, err := decodeCounts(usage.Get(principal))
	if err != nil {
		return err
	}
	return c.update(usage, principal, seal, false)
}
