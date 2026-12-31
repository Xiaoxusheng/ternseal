package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"time"

	"github.com/Xiaoxusheng/ternseal/live"
)

// 限定重连只发生在传输层。输出失败和进度更新失败时停止，避免跨记录重复输出。
var errFollowLocal = errors.New("live: local input, output or checkpoint failed")

type follower struct {
	topic     string
	pos       live.Cursor
	progress  *checkpoint
	out, diag io.Writer
	lines     <-chan chatLine
	lastSent  uint64
	uncertain bool
}

type followOutput struct{ io.Writer }

func (w followOutput) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return n, errors.Join(errFollowLocal, err)
	}
	return n, nil
}

func followLive(ctx context.Context, o options, cmd, topic string, after live.Cursor, in io.Reader, out, diag io.Writer) (result error) {
	if cmd != "watch" && cmd != "subscribe" && cmd != "chat" {
		return live.ErrInvalid
	}
	if o.checkpoint != "" && (cmd != "subscribe" || after != (live.Cursor{}) || !checkpointName.MatchString(o.checkpoint)) {
		return live.ErrInvalid
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	f := follower{topic: topic, pos: after, out: followOutput{out}, diag: diag}
	if cmd == "chat" {
		f.lines = readChatLines(ctx, in)
	}
	var scope [32]byte
	const initial = 500 * time.Millisecond
	delay := initial
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		cfg, err := clientTLS(o)
		if err != nil {
			return err
		}
		attempt, stop := context.WithTimeout(ctx, 8*time.Second)
		c, err := live.Dial(attempt, o.addr, cfg)
		stop()
		if err == nil {
			id := followScope(o.addr, topic, cfg.Certificates[0].Certificate[0], c.ServerFingerprint())
			if scope != ([32]byte{}) && scope != id {
				c.Close()
				return errScopeChanged
			}
			scope = id
			if o.checkpoint != "" && f.progress == nil {
				f.progress, f.pos, err = openCheckpoint(o.dir, o.checkpoint, scope)
				if err != nil {
					c.Close()
					return err
				}
				defer func() { result = errors.Join(result, f.progress.db.Close()) }()
			}
			start := time.Now()
			err = f.attach(ctx, c, cmd)
			c.Close()
			if time.Since(start) >= 30*time.Second {
				delay = initial
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil || errors.Is(err, errFollowLocal) || !live.Retryable(err) {
			return err
		}
		// 每次独立取区间上半段的随机值，避免短暂恢复后所有客户端一起重连。
		wait := delay/2 + rand.N(delay/2)
		fmt.Fprintln(diag, "RECONNECT", wait.Round(time.Millisecond))
		delay = min(delay*2, 10*time.Second)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

func (f *follower) attach(ctx context.Context, c *live.Client, cmd string) error {
	if cmd == "watch" {
		v, err := c.Watch(ctx, f.topic)
		if err != nil {
			return err
		}
		defer v.Close()
		fmt.Fprintln(f.diag, "READY")
		_, err = io.Copy(f.out, v)
		return err
	}
	sub, err := c.Subscribe(ctx, f.topic, f.pos, cmd == "chat" && f.pos == (live.Cursor{}))
	if err != nil {
		return err
	}
	defer sub.Close()
	// 即使还没有收到第一条事件，也必须从首次登记的位置续读。
	if f.pos == (live.Cursor{}) {
		if err = f.advance(sub.Position()); err != nil {
			return err
		}
	}
	fmt.Fprintln(f.diag, "READY")
	if cmd == "chat" {
		return f.chat(ctx, c, sub)
	}
	for {
		ev, err := sub.Next()
		if err != nil {
			return err
		}
		if err = f.accept(sub, ev); err != nil {
			return err
		}
	}
}

func (f *follower) advance(pos live.Cursor) error {
	if f.progress != nil {
		if err := f.progress.save(pos); err != nil {
			return errors.Join(errFollowLocal, err)
		}
	}
	f.pos = pos
	return nil
}

func (f *follower) accept(sub *live.Subscription, ev live.Event) error {
	if err := writeLiveEvent(ev, f.out); err != nil {
		return err
	}
	if err := f.advance(ev.Cursor); err != nil {
		return err
	}
	// 服务端不储存消费进度。即使确认丢失，已完整输出的消息也不用在本进程内重放。
	return sub.Ack()
}

type chatLine struct {
	number int
	text   string
	err    error
}

// 重连时继续使用同一输入流，不启动第二个并行读取 stdin 的协程。
// 输入端一次只交出一行，网络恢复前暂停后续读取。
func readChatLines(ctx context.Context, in io.Reader) <-chan chatLine {
	ch := make(chan chatLine)
	go func() {
		defer close(ch)
		scan := bufio.NewScanner(in)
		scan.Buffer(nil, live.MaxMessage+2)
		for n := 1; ctx.Err() == nil && scan.Scan(); n++ {
			if len(scan.Bytes()) == 0 {
				continue
			}
			select {
			case <-ctx.Done():
				return
			case ch <- chatLine{number: n, text: scan.Text()}:
			}
		}
		if err := scan.Err(); err != nil {
			select {
			case <-ctx.Done():
			case ch <- chatLine{err: err}:
			}
		}
	}()
	return ch
}

func (f *follower) chat(ctx context.Context, c *live.Client, sub *live.Subscription) error {
	type delivery struct {
		ev  live.Event
		err error
	}
	events := make(chan delivery, 1)
	// 每次只允许一次 Next，发完 ACK 再启动下一次。提前退出由 sub.Close 解除阻塞。
	next := func() {
		go func() {
			ev, err := sub.Next()
			events <- delivery{ev, err}
		}()
	}
	next()
	for f.lines != nil || f.pos.Seq < f.lastSent {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case item := <-events:
			if item.err != nil {
				return item.err
			}
			if err := f.accept(sub, item.ev); err != nil {
				return err
			}
			next()
		case line, ok := <-f.lines:
			if !ok {
				f.lines = nil
				continue
			}
			if line.err != nil {
				return errors.Join(errFollowLocal, line.err)
			}
			pos, err := c.Publish(ctx, f.topic, []byte(line.text))
			if err != nil {
				if live.Retryable(err) {
					// 未知是否已入库。仅续读，不自动重发，也不输出聊天正文。
					f.uncertain = true
					fmt.Fprintln(f.diag, "PUBLISH UNKNOWN line", line.number, "not retried")
				}
				return err
			}
			if pos.Epoch != f.pos.Epoch {
				return live.ErrGap
			}
			f.lastSent = pos.Seq
		}
	}
	if f.uncertain {
		return errors.New("live: unresolved chat publication; check history before resending")
	}
	return nil
}
