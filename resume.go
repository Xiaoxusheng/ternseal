package tern

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
)

// ErrReview 表示权限、冲突、过期或终态不一致需人工核对，仍可显式 Check。
var ErrReview = errors.New("tern: receipt requires review, use CHECK or reconcile with the service")

// 仅将未能取得有效响应的通信错误交给恢复流程。不能把本地存储故障当成网络故障。
type exchangeError struct{ error }

func (e *exchangeError) Unwrap() error { return e.error }

// Resume 按已保存的决定继续一笔写入。PENDING 先查询，未查到时可能重发原文。
// STOPPING 只封存。只想查询请调用 Check。临时重连不会替换或关闭调用方的连接。
func (j *Journal) Resume(ctx context.Context, c *Client, id string) (wire.Message, error) {
	ctx, cancel := context.WithTimeout(ctx, maxDuration)
	defer cancel()
	return j.recover(ctx, c, id, false)
}

// 在尚有重试次数时为下一次握手和查询留出时间，防止静默断网耗尽全部预算。
func attemptContext(ctx context.Context, last bool) (context.Context, context.CancelFunc) {
	if last {
		return context.WithCancel(ctx)
	}
	deadline, _ := ctx.Deadline()
	return context.WithTimeout(ctx, min(10*time.Second, time.Until(deadline)/2))
}

func (j *Journal) recover(ctx context.Context, first *Client, id string, fresh bool) (wire.Message, error) {
	const maxRetries = 4
	c := first
	defer func() {
		if c != first {
			c.Close()
		}
	}()
	redial := false
	for retry := 0; ; retry++ {
		if retry > 0 {
			delay := rand.N((100 * time.Millisecond) << (retry - 1))
			select {
			case <-ctx.Done():
				return wire.Message{}, ctx.Err()
			case <-time.After(delay):
			}
		}
		if err := ctx.Err(); err != nil {
			return wire.Message{}, err
		}
		last := retry == maxRetries
		if redial {
			handshake, cancel := attemptContext(ctx, last)
			next, err := Dial(handshake, first.addr, first.cfg)
			cancel()
			if err != nil {
				var timeout net.Error
				if !last && errors.As(err, &timeout) && timeout.Timeout() {
					continue
				}
				return wire.Message{}, err
			}
			if c != first {
				c.Close()
			}
			c, redial = next, false
		}
		action := wire.Check
		if fresh {
			action = 0
			fresh = false
		}
		round, cancel := attemptContext(ctx, last)
		res, err := j.attempt(round, c, id, action, true)
		if err == nil && res.Code == wire.Unseen {
			// 重新检查日志里的停止决定和终态，绝不根据旧快照直接重发。
			res, err = j.attempt(round, c, id, 0, true)
		}
		cancel()
		var lost *exchangeError
		if err != nil {
			if !errors.As(err, &lost) {
				return wire.Message{}, err
			}
			if ctx.Err() != nil {
				return wire.Message{}, ctx.Err()
			}
			if first.cluster != nil && first.cluster.terminal(err) {
				return wire.Message{}, err
			}
			// 集群切换由同一个 Client 完成，禁止降级为单地址客户端。
			redial = first.cluster == nil
		} else if res.Code != wire.Busy && res.Code != wire.Unavailable {
			return res, nil
		}
		if last {
			return res, err
		}
	}
}
