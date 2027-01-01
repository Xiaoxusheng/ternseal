package tern

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
	bolt "go.etcd.io/bbolt"
)

// Journal 是调用端的持久意图日志。每个进程只打开一次，允许并发使用。
type Journal struct {
	db      *bolt.DB
	writers atomic.Int32
}

// JournalOptions 调整同一日志内的并发合并，不改变同步提交和恢复语义。
type JournalOptions struct {
	// MaxBatchDelay 为并发写入收集同批请求的等待时间，零值使用 1 ms。
	// 单个写入直接提交。等待写锁与磁盘同步的时间另计。
	MaxBatchDelay time.Duration
}

var intents = []byte("tern/1-d01/client")

type Intent struct {
	Ticket string
	Method wire.Code
	State  string
}

type entry struct {
	Scope    [32]byte
	Step     []byte `json:"Step,omitempty"`
	Original []byte
	Stopping bool
	Review   bool
	Final    []byte
}

// OpenJournal 打开客户端专用文件。日志含请求正文，请勿放入公共目录。
func OpenJournal(path string) (*Journal, error) {
	return OpenJournalWithOptions(path, JournalOptions{})
}

// OpenJournalWithOptions 在接收写入前固定合并参数。过长的等待会增加尾延迟。
func OpenJournalWithOptions(path string, opts JournalOptions) (*Journal, error) {
	if opts.MaxBatchDelay < 0 {
		return nil, errors.New("tern: negative journal batch delay")
	}
	if opts.MaxBatchDelay == 0 {
		opts.MaxBatchDelay = time.Millisecond
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	var create bool
	err = db.View(func(tx *bolt.Tx) error {
		k, _ := tx.Cursor().First()
		create = k == nil
		if !create && tx.Bucket(intents) == nil {
			return errors.New("tern: not a client journal")
		}
		return nil
	})
	if err == nil && create {
		err = db.Update(func(tx *bolt.Tx) error {
			_, err := tx.CreateBucket(intents)
			return err
		})
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	db.MaxBatchSize = 16
	db.MaxBatchDelay = opts.MaxBatchDelay
	return &Journal{db: db}, nil
}

func (j *Journal) Close() error { return j.db.Close() }

// 单个写入直接提交。并发时合并客户端的落盘操作，仍等同步提交成功才返回。
// Batch 可能在回滚后重跑回调，回调必须只操作事务内的数据，禁止发包。
func (j *Journal) update(fn func(*bolt.Tx) error) error {
	n := j.writers.Add(1)
	defer j.writers.Add(-1)
	if n == 1 {
		return j.db.Update(fn)
	}
	return j.db.Batch(fn)
}

func ticket(m wire.Message) string {
	sum := sha256.Sum256(m.Fields[wire.Op])
	return hex.EncodeToString(sum[:10])
}

func (e entry) save(b *bolt.Bucket, id string) error {
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return b.Put([]byte(id), raw)
}

func load(b *bolt.Bucket, id string) (entry, wire.Message, error) {
	var e entry
	raw := b.Get([]byte(id))
	if raw == nil {
		return e, wire.Message{}, errors.New("tern: unknown ticket")
	}
	if err := json.Unmarshal(raw, &e); err != nil {
		return e, wire.Message{}, err
	}
	req, err := wire.Decode(e.Original)
	if err != nil || req.Code < wire.Put || req.Code > wire.Call || ticket(req) != id {
		return e, wire.Message{}, errors.New("tern: invalid journal record")
	}
	return e, req, nil
}

// Prepare 先落盘再返回本地票号。调用方应保存票号，用 Send 发出原请求。
func (j *Journal) Prepare(c *Client, req wire.Message) (string, error) {
	return j.prepare(c.scope, req)
}

func (j *Journal) prepare(scope [32]byte, req wire.Message) (string, error) {
	if req.Code < wire.Put || req.Code > wire.Call {
		return "", errors.New("tern: only original writes can be journaled")
	}
	raw, err := wire.Encode(req)
	if err != nil {
		return "", err
	}
	id := ticket(req)
	err = j.update(func(tx *bolt.Tx) error {
		b := tx.Bucket(intents)
		if b.Get([]byte(id)) != nil {
			prev, _, err := load(b, id)
			if err != nil {
				return err
			}
			if prev.Scope != scope || !bytes.Equal(prev.Original, raw) {
				return errors.New("tern: conflicting intent")
			}
			return nil
		}
		return (entry{Scope: scope, Original: raw}).save(b, id)
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// List 仅列票号、方法和状态，不输出正文、操作号或身份。
func (j *Journal) List() ([]Intent, error) {
	out := []Intent{}
	err := j.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(intents)
		return b.ForEach(func(k, _ []byte) error {
			e, req, err := load(b, string(k))
			if err != nil {
				return err
			}
			state := "PENDING"
			if e.Stopping {
				state = "STOPPING"
			}
			if len(e.Final) > 0 {
				m, err := e.result(req)
				if err != nil {
					return err
				}
				state = "DONE/" + m.Code.String()
			}
			if e.Review {
				state = "REVIEW"
			}
			out = append(out, Intent{Ticket: string(k), Method: req.Code, State: state})
			return nil
		})
	})
	return out, err
}

// Result 读取本地保存的终态，不连接服务器。ok 为 false 时仍需查询或对账。
func (j *Journal) Result(id string) (m wire.Message, ok bool, err error) {
	err = j.db.View(func(tx *bolt.Tx) error {
		e, req, err := load(tx.Bucket(intents), id)
		if err != nil || len(e.Final) == 0 {
			return err
		}
		m, err = e.result(req)
		ok = err == nil
		return err
	})
	return
}

func (e entry) result(req wire.Message) (wire.Message, error) {
	m, err := wire.Decode(e.Final)
	if err != nil || m.Code.IsAttemptError() || wire.ValidateResponse(req, m) != nil {
		return wire.Message{}, errors.New("tern: corrupt local result")
	}
	return m, nil
}

// Stop 只在本地禁止原请求再次发送。它允许离线调用，随后必须联网 Seal 才能确认结果。
func (j *Journal) Stop(id string) error {
	return j.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(intents)
		e, _, err := load(b, id)
		if err != nil {
			return err
		}
		if e.Stopping || len(e.Final) > 0 {
			return nil
		}
		e.Stopping = true
		return e.save(b, id)
	})
}

// Send 提交或原样重发未决请求。禁止重发已进入停止流程或已有终态的操作。
func (j *Journal) Send(ctx context.Context, c *Client, id string) (wire.Message, error) {
	return j.attempt(ctx, c, id, 0, false)
}

// Check 从当前服务器查询，结果仍须匹配原始条件。
func (j *Journal) Check(ctx context.Context, c *Client, id string) (wire.Message, error) {
	return j.attempt(ctx, c, id, wire.Check, false)
}

// Seal 在发包前持久化 STOPPING，即使进程退出也不能再发原请求。
func (j *Journal) Seal(ctx context.Context, c *Client, id string) (wire.Message, error) {
	return j.attempt(ctx, c, id, wire.Seal, false)
}

func (j *Journal) attempt(ctx context.Context, c *Client, id string, action wire.Code, automatic bool) (wire.Message, error) {
	if c.cluster != nil && action == 0 {
		// 失联或无法确认提交时回到日志恢复流程。CHECK 后须重新读取本地停止决定。
		ctx, cancel := context.WithTimeout(ctx, maxDuration)
		defer cancel()
		var uncertain bool
		send := func(ctx context.Context, req wire.Message) (wire.Message, error) {
			m, err := c.cluster.once(ctx, req)
			uncertain = err != nil || m.Code == wire.Unavailable
			return m, err
		}
		res, err := j.attemptVia(ctx, c.scope, send, id, action, automatic)
		if uncertain && !automatic && ctx.Err() == nil && !c.cluster.terminal(err) {
			return j.recover(ctx, c, id, false)
		}
		return res, err
	}
	return j.attemptVia(ctx, c.scope, c.RoundTrip, id, action, automatic)
}

func (j *Journal) attemptVia(ctx context.Context, scope [32]byte, roundTrip func(context.Context, wire.Message) (wire.Message, error), id string, action wire.Code, automatic bool) (wire.Message, error) {
	var original, local wire.Message
	// 原写入和 CHECK 只读快照。手动 SEAL 必须在发包前提交停止决定。
	// 已获准的在途请求与 SEAL 由服务端按同一 Op 裁决。
	transact := j.db.View
	if action == wire.Seal {
		transact = j.db.Update
	}
	err := transact(func(tx *bolt.Tx) error {
		b := tx.Bucket(intents)
		e, req, err := load(b, id)
		if err != nil {
			return err
		}
		if e.Scope != scope {
			return errors.New("tern: service or client identity changed")
		}
		original = req
		if automatic {
			switch {
			case e.Review:
				return ErrReview
			case len(e.Final) != 0:
				local, err = e.result(req)
				return err
			case e.Stopping:
				// STOPPING 已落盘。即使刚刚查到 UNSEEN，也不允许再发原文。
				action = wire.Seal
			}
		}
		if action == 0 && (e.Stopping || e.Review || len(e.Final) > 0) {
			return errors.New("tern: cannot resend, use CHECK")
		}
		if action == wire.Seal && !e.Stopping && len(e.Final) == 0 {
			e.Stopping = true
			return e.save(b, id)
		}
		return nil
	})
	if err != nil || local.Code != 0 {
		return local, err
	}
	send := original
	if action != 0 {
		send, err = Reference(original, action)
		if err != nil {
			return wire.Message{}, err
		}
	}
	res, err := roundTrip(ctx, send)
	if err != nil {
		if automatic {
			return wire.Message{}, &exchangeError{err}
		}
		return wire.Message{}, err
	}
	if res.Code == wire.Conflict || res.Code == wire.Expired || res.Code == wire.Denied {
		err = j.db.Update(func(tx *bolt.Tx) error {
			b := tx.Bucket(intents)
			e, _, err := load(b, id)
			if err != nil || len(e.Final) > 0 {
				return err
			}
			e.Review = true
			return e.save(b, id)
		})
		return res, err
	}
	if res.Code.IsAttemptError() || res.Code == wire.Unseen {
		return res, nil
	}
	if err = wire.ValidateResponse(original, res); err != nil {
		return wire.Message{}, fmt.Errorf("tern: invalid receipt: %w", err)
	}
	final, err := wire.Encode(res)
	if err != nil {
		return wire.Message{}, err
	}
	var inconsistent bool
	err = j.update(func(tx *bolt.Tx) error {
		inconsistent = false
		b := tx.Bucket(intents)
		e, _, err := load(b, id)
		if err != nil {
			return err
		}
		if len(e.Final) > 0 {
			if !bytes.Equal(e.Final, final) {
				// 留存第一份证据。先持久化停止自动恢复的决定，再向调用者报错。
				e.Review, inconsistent = true, true
				return e.save(b, id)
			}
			return nil
		}
		e.Review = false
		e.Final = final
		return e.save(b, id)
	})
	if err != nil {
		return wire.Message{}, fmt.Errorf("tern: persist result: %w", err)
	}
	if inconsistent {
		return wire.Message{}, fmt.Errorf("tern: inconsistent final receipts: %w", ErrReview)
	}
	return res, nil
}
