package tern

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Xiaoxusheng/ternseal/wire"
	bolt "go.etcd.io/bbolt"
)

var (
	// ErrStepConflict 表示同一步骤绑定了不同的请求或身份，禁止自动换号重试。
	ErrStepConflict = errors.New("tern: step key conflicts with the original operation or identity")
	stepKeys        = []byte("tern/1-d01/steps")
)

// Invoke 在同一份 Journal 内按工作流步骤去重。调用方须提供稳定、唯一的步骤键。
// 首次发送前持久化绑定。再次调用表示仍希望执行，恢复时只用第一次落盘的字节。
// 非空票号在出错时仍然有效。需核对返回码，业务拒绝也是确定的回执。
func (j *Journal) Invoke(ctx context.Context, c *Client, key string, req wire.Message) (string, wire.Message, error) {
	ctx, cancel := context.WithTimeout(ctx, maxDuration)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return "", wire.Message{}, err
	}
	id, fresh, err := j.PrepareOnce(c, key, req)
	if err != nil {
		return "", wire.Message{}, err
	}
	res, err := j.recover(ctx, c, id, fresh)
	return id, res, err
}

// PrepareOnce 只保存步骤，不发包。新步骤的请求须由 NewWrite 独立创建。
// 键只用于本地日志。重复调用时只允许 Op 不同，返回原票号和 fresh=false。
func (j *Journal) PrepareOnce(c *Client, key string, req wire.Message) (id string, fresh bool, err error) {
	if len(key) == 0 || len(key) > 256 || !utf8.ValidString(key) ||
		strings.TrimSpace(key) != key || strings.IndexFunc(key, unicode.IsControl) >= 0 {
		return "", false, errors.New("tern: invalid step key")
	}
	if req.Code < wire.Put || req.Code > wire.Call {
		return "", false, errors.New("tern: only original writes can be journaled")
	}
	raw, err := wire.Encode(req)
	if err != nil {
		return "", false, err
	}
	digest := sha256.Sum256([]byte(key))
	// 先只读查找，未命中才在写锁下再次查询并创建。Batch 回滚重跑时重置返回值。
	bind := func(tx *bolt.Tx) error {
		id, fresh = "", false
		b, index := tx.Bucket(intents), tx.Bucket(stepKeys)
		if index == nil {
			// 老日志没有索引。建立后用意图表的序号标记，拒绝静默重建缺失的索引。
			if b.Sequence() != 0 {
				return errors.New("tern: missing step index")
			}
			if !tx.Writable() {
				return nil
			}
			var e error
			if index, e = tx.CreateBucket(stepKeys); e != nil {
				return e
			}
			if e = b.SetSequence(1); e != nil {
				return e
			}
		}
		if existing := index.Get(digest[:]); existing != nil {
			id = string(existing)
			saved, prev, e := load(b, id)
			if e != nil {
				return e
			}
			if saved.Scope != c.scope || !bytes.Equal(saved.Step, digest[:]) || !sameStep(prev, req) {
				return ErrStepConflict
			}
			return nil
		}
		if !tx.Writable() {
			return nil
		}
		id, fresh = ticket(req), true
		if b.Get([]byte(id)) != nil {
			return ErrStepConflict
		}
		record := entry{Scope: c.scope, Step: digest[:], Original: raw}
		if e := record.save(b, id); e != nil {
			return e
		}
		return index.Put(digest[:], []byte(id))
	}
	if err = j.db.View(bind); err == nil && id == "" {
		err = j.update(bind)
	}
	if err != nil {
		return "", false, err
	}
	return id, fresh, nil
}

func sameStep(prev, candidate wire.Message) bool {
	if prev.Code != candidate.Code || !bytes.Equal(prev.Body, candidate.Body) || len(prev.Fields) != len(candidate.Fields) {
		return false
	}
	for tag, v := range prev.Fields {
		if w, ok := candidate.Fields[tag]; !ok || (tag != wire.Op && !bytes.Equal(v, w)) {
			return false
		}
	}
	return true
}
