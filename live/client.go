package live

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"sync/atomic"

	"github.com/Xiaoxusheng/ternseal/internal/link"
	"github.com/quic-go/quic-go"
)

// Client 可在同一连接上同时发布、订阅、推流和观看。
// Dial 的 ctx 仅用于建立连接，各操作的 ctx 控制相应流的整个生命周期。
type Client struct{ conn *quic.Conn }

func Dial(ctx context.Context, addr string, cfg *tls.Config) (*Client, error) {
	if cfg == nil {
		return nil, ErrInvalid
	}
	tc, err := link.Credentials(cfg, cfg.ServerName, ALPN, false)
	if err != nil {
		return nil, err
	}
	c, err := quic.DialAddr(ctx, addr, tc, liveConfig(false))
	if err != nil {
		return nil, err
	}
	state := c.ConnectionState()
	if state.Used0RTT || len(state.TLS.VerifiedChains) == 0 {
		c.CloseWithError(0x20, "")
		return nil, ErrDenied
	}
	return &Client{conn: c}, nil
}

func (c *Client) Close() error { return c.conn.CloseWithError(0, "") }

// 一个操作使用一条双向流。取消某个操作不会中断同一连接上的其他活动。
type exchange struct {
	ctx    context.Context
	st     *quic.Stream
	stop   func() bool
	closed atomic.Bool
}

func (x *exchange) reset() {
	if x.closed.CompareAndSwap(false, true) {
		x.st.CancelRead(0x20)
		x.st.CancelWrite(0x20)
	}
}

func (x *exchange) fail(err error) error {
	x.stop()
	x.reset()
	if e := x.ctx.Err(); e != nil {
		return e
	}
	return err
}

func (x *exchange) check() error {
	if err := x.ctx.Err(); err != nil {
		return err
	}
	if x.closed.Load() {
		return ErrClosed
	}
	return nil
}

func (x *exchange) receive(want byte) ([]byte, error) {
	for {
		if err := x.check(); err != nil {
			return nil, err
		}
		k, b, err := read(x.st)
		if err != nil {
			return nil, x.fail(err)
		}
		if k == want {
			return b, nil
		}
		// DATA 不能为空。观看端只在完整 END 和 FIN 后返回 EOF。
		if k == end && want == data {
			if err := x.finish(); err != nil {
				return nil, err
			}
			return nil, io.EOF
		}
		if k == ping && (want == data || want == event) {
			continue
		}
		if k == failure && int(b[0]) < len(reasons) {
			return nil, x.fail(reasons[b[0]])
		}
		return nil, x.fail(ErrInvalid)
	}
}

func (x *exchange) finish() error {
	if err := expectFIN(x.st); err != nil {
		return x.fail(err)
	}
	x.stop()
	x.closed.Store(true)
	return nil
}

func (c *Client) open(ctx context.Context, k byte, topic string, extra []byte) (*exchange, Cursor, error) {
	if !validTopic(topic) {
		return nil, Cursor{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, Cursor{}, err
	}
	st, err := c.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, Cursor{}, err
	}
	x := &exchange{ctx: ctx, st: st}
	x.stop = context.AfterFunc(ctx, x.reset)
	if err = send(st, k, opener(topic, extra)); err != nil {
		return nil, Cursor{}, x.fail(err)
	}
	if k == publish || k == watch {
		if err = st.Close(); err != nil {
			return nil, Cursor{}, x.fail(err)
		}
	}
	b, err := x.receive(ready)
	if err != nil {
		return nil, Cursor{}, err
	}
	var pos Cursor
	if k == stream || k == watch {
		if len(b) != 0 {
			return nil, Cursor{}, x.fail(ErrInvalid)
		}
	} else {
		pos, err = decodeCursor(b)
		if err != nil {
			return nil, Cursor{}, x.fail(err)
		}
	}
	return x, pos, nil
}

// Publish 等待服务端提交并完整返回发布位置。网络错误时结果可能未知，不自动重试。
func (c *Client) Publish(ctx context.Context, topic string, msg []byte) (Cursor, error) {
	if len(msg) == 0 || len(msg) > MaxMessage {
		return Cursor{}, ErrInvalid
	}
	x, pos, err := c.open(ctx, publish, topic, msg)
	if err != nil {
		return Cursor{}, err
	}
	if pos.Seq == 0 {
		return Cursor{}, x.fail(ErrInvalid)
	}
	if err = x.finish(); err != nil {
		return Cursor{}, err
	}
	return pos, nil
}

// ErrPending 表示调用方还没有确认上一条事件。
var ErrPending = errors.New("live: acknowledge the pending event first")

// Subscription 的 Next、Ack、Position 由一个消费者依次调用。Close 可以并发取消等待。
type Subscription struct {
	x       *exchange
	pos     Cursor
	pending Cursor
}

// Subscribe 从 after 之后继续。零游标从最早保留的消息开始，tailOnly 仅读取新消息。
func (c *Client) Subscribe(ctx context.Context, topic string, after Cursor, tailOnly bool) (*Subscription, error) {
	k := subscribe
	var extra []byte
	if after != (Cursor{}) {
		if tailOnly || after.Epoch == [16]byte{} {
			return nil, ErrInvalid
		}
		extra = after.encode()
	}
	if tailOnly {
		k = tail
	}
	x, pos, err := c.open(ctx, k, topic, extra)
	if err != nil {
		return nil, err
	}
	if after != (Cursor{}) && pos != after {
		return nil, x.fail(ErrInvalid)
	}
	return &Subscription{x: x, pos: pos}, nil
}

// Position 返回起点或最后一次成功发送确认的位置。跨进程恢复需调用方自行持久化。
func (s *Subscription) Position() Cursor { return s.pos }

func (s *Subscription) Next() (Event, error) {
	if err := s.x.check(); err != nil {
		return Event{}, err
	}
	if s.pending != (Cursor{}) {
		return Event{}, ErrPending
	}
	b, err := s.x.receive(event)
	if err != nil {
		return Event{}, err
	}
	pos, err := decodeCursor(b[:24])
	if err != nil || pos.Epoch != s.pos.Epoch || pos.Seq == 0 || pos.Seq != s.pos.Seq+1 {
		return Event{}, s.x.fail(ErrInvalid)
	}
	s.pending = pos
	return Event{Cursor: pos, Data: b[24:]}, nil
}

// Ack 在应用完成处理后调用，仅允许服务器发送下一条事件，不替应用保存进度。
func (s *Subscription) Ack() error {
	if err := s.x.check(); err != nil {
		return err
	}
	if s.pending == (Cursor{}) {
		return ErrInvalid
	}
	if err := send(s.x.st, ack, s.pending.encode()); err != nil {
		return s.x.fail(err)
	}
	s.pos, s.pending = s.pending, Cursor{}
	return nil
}

func (s *Subscription) Close() error { s.x.stop(); s.x.reset(); return nil }

// Source 将有序字节拆分成媒体帧，Write 和 Close 须串行调用。
// 上游读取失败时应调用 Abort，以免将不完整的流标为正常结束。
type Source struct{ x *exchange }

func (c *Client) OpenStream(ctx context.Context, topic string) (*Source, error) {
	x, _, err := c.open(ctx, stream, topic, nil)
	if err != nil {
		return nil, err
	}
	return &Source{x: x}, nil
}

// Context 在本地停止写入或远端停止接收时取消。
func (s *Source) Context() context.Context { return s.x.st.Context() }

func (s *Source) Write(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		if err := s.x.check(); err != nil {
			return n, err
		}
		size := min(MaxMedia, len(p))
		if err := send(s.x.st, data, p[:size]); err != nil {
			return n, s.x.fail(err)
		}
		n += size
		p = p[size:]
	}
	return n, nil
}

// Abort 可以并发中断写操作。
func (s *Source) Abort() { s.x.stop(); s.x.reset() }

// Close 仅等待中继确认正常结束，不表示所有观看者都已接收或解码。
func (s *Source) Close() error {
	if err := s.x.check(); err != nil {
		return err
	}
	if err := send(s.x.st, end, nil); err != nil {
		return s.x.fail(err)
	}
	if err := s.x.st.Close(); err != nil {
		return s.x.fail(err)
	}
	if _, err := s.x.receive(end); err != nil {
		return err
	}
	return s.x.finish()
}

// Viewer 从加入后的下一块开始读。一个读者可与 Close 并发。
type Viewer struct {
	x         *exchange
	remaining []byte
	eof       bool
}

func (c *Client) Watch(ctx context.Context, topic string) (*Viewer, error) {
	x, _, err := c.open(ctx, watch, topic, nil)
	if err != nil {
		return nil, err
	}
	return &Viewer{x: x}, nil
}

func (v *Viewer) Read(p []byte) (int, error) {
	if v.eof {
		return 0, io.EOF
	}
	if err := v.x.check(); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if len(v.remaining) == 0 {
		b, err := v.x.receive(data)
		if err != nil {
			v.eof = err == io.EOF
			return 0, err
		}
		v.remaining = b
	}
	n := copy(p, v.remaining)
	v.remaining = v.remaining[n:]
	return n, nil
}

func (v *Viewer) Close() error { v.x.stop(); v.x.reset(); return nil }
