package live

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/internal/localpki"
)

// 在临时端口上执行完整的双向 TLS 握手。每次 dial 都建立独立的 QUIC 连接。
func liveLab(t *testing.T, allow Authorize) (context.Context, func() *Client) {
	t.Helper()
	dir := t.TempDir()
	if err := localpki.Generate(dir); err != nil {
		t.Fatal(err)
	}
	serverTLS, err := localpki.Server(dir)
	if err != nil {
		t.Fatal(err)
	}
	clientTLS, err := localpki.Client(dir)
	if err != nil {
		t.Fatal(err)
	}
	if allow == nil {
		allow = func(peer *x509.Certificate, _ string, _ Action) bool {
			return len(peer.DNSNames) == 1 && peer.DNSNames[0] == localpki.ClientName
		}
	}
	h := historyForTest(t, filepath.Join(dir, "live.db"), 2)
	s, err := Listen("127.0.0.1:0", localpki.Host, serverTLS, h, allow)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Serve did not exit after cancellation")
		}
	})
	return ctx, func() *Client {
		t.Helper()
		c, err := Dial(ctx, s.Addr().String(), clientTLS)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
}

func TestLiveDuplexResume(t *testing.T) {
	ctx, dial := liveLab(t, nil)
	c := dial()
	initial, err := c.Publish(ctx, "chat", []byte("before"))
	if err != nil {
		t.Fatal(err)
	}
	sub, err := c.Subscribe(ctx, "chat", Cursor{}, true)
	if err != nil || sub.Position() != initial {
		t.Fatal("tail", err)
	}

	// 同一连接读订阅的同时写满一条消息，连同帧头超过初始流量窗口。
	msg := bytes.Repeat([]byte{0, 255}, MaxMessage/2)
	type result struct {
		pos Cursor
		err error
	}
	sent := make(chan result, 1)
	go func() {
		pos, err := c.Publish(ctx, "chat", msg)
		sent <- result{pos, err}
	}()
	ev, err := sub.Next()
	if err != nil {
		t.Fatal(err)
	}
	if r := <-sent; r.err != nil || ev.Cursor != r.pos || !bytes.Equal(ev.Data, msg) {
		t.Fatal("publish/subscribe mismatch", r.err)
	}
	if _, err := sub.Next(); !errors.Is(err, ErrPending) || sub.Position() != initial {
		t.Fatal("advanced before ack", err)
	}
	if err := sub.Ack(); err != nil || sub.Position() != ev.Cursor {
		t.Fatal("ack", err)
	}
	saved := sub.Position().String()
	last, err := c.Publish(ctx, "chat", []byte("redeliver"))
	if err != nil {
		t.Fatal(err)
	}
	if ev, err := sub.Next(); err != nil || ev.Cursor != last {
		t.Fatal("delivery before disconnect", err)
	}
	// 未确认最后一条就断开。新连接带已保存的确认位置续订。
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	pos, err := ParseCursor(saved)
	if err != nil {
		t.Fatal(err)
	}
	c = dial()
	replay, err := c.Subscribe(ctx, "chat", pos, false)
	if err != nil {
		t.Fatal(err)
	}
	defer replay.Close()
	if ev, err := replay.Next(); err != nil || ev.Cursor != last || string(ev.Data) != "redeliver" {
		t.Fatal("resume", err)
	}
	if err := replay.Ack(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Publish(ctx, "chat", []byte("trim")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Subscribe(ctx, "chat", initial, false); !errors.Is(err, ErrGap) {
		t.Fatal("stale cursor", err)
	}
}

func TestLivePermissions(t *testing.T) {
	var readOnly, revoked atomic.Bool
	ctx, dial := liveLab(t, func(_ *x509.Certificate, topic string, action Action) bool {
		if topic != "public" {
			return false
		}
		if action == Subscribe || action == Watch {
			return !revoked.Load()
		}
		return !readOnly.Load()
	})
	c := dial()
	readOnly.Store(true)
	if _, err := c.Publish(ctx, "public", []byte("denied")); !errors.Is(err, ErrDenied) {
		t.Fatal("read-only publish", err)
	}
	if _, err := c.OpenStream(ctx, "public"); !errors.Is(err, ErrDenied) {
		t.Fatal("read-only stream", err)
	}
	if _, err := c.Subscribe(ctx, "private", Cursor{}, true); !errors.Is(err, ErrDenied) {
		t.Fatal("restricted topic", err)
	}
	sub, err := c.Subscribe(ctx, "public", Cursor{}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	viewer, err := c.Watch(ctx, "public")
	if err != nil {
		t.Fatal(err)
	}
	defer viewer.Close()

	// 订阅已打开，再撤销读取权限。新事件必须在发送前重新鉴权。
	revoked.Store(true)
	readOnly.Store(false)
	if _, err := c.Publish(ctx, "public", []byte("hidden")); err != nil {
		t.Fatal(err)
	}
	if _, err := sub.Next(); !errors.Is(err, ErrDenied) {
		t.Fatal("revoked subscription", err)
	}
}

func TestLiveVideoFanout(t *testing.T) {
	ctx, dial := liveLab(t, nil)
	c := dial()
	first, err := c.Watch(ctx, "video")
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	src, err := c.OpenStream(ctx, "video")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.OpenStream(ctx, "video"); !errors.Is(err, ErrBusy) {
		t.Fatal("second source", err)
	}
	// 在源仍然打开时读到数据，并以此为同步点让另一个连接中途加入。
	prefix := []byte("prefix")
	if n, err := src.Write(prefix); err != nil || n != len(prefix) {
		t.Fatal("prefix write", n, err)
	}
	buf := make([]byte, len(prefix))
	if _, err := io.ReadFull(first, buf); err != nil || !bytes.Equal(prefix, buf) {
		t.Fatal("prefix read", err)
	}
	second, err := dial().Watch(ctx, "video")
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	payload := bytes.Repeat([]byte{0, 0x47, 0xff}, MaxMedia)
	if n, err := src.Write(payload); err != nil || n != len(payload) {
		t.Fatal("split write", n, err)
	}
	if err := src.Close(); err != nil {
		t.Fatal(err)
	}
	for i, v := range []*Viewer{first, second} {
		got, err := io.ReadAll(v)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatal("viewer", i, len(got), err)
		}
	}
}

func TestLiveCancellationAndAbort(t *testing.T) {
	ctx, dial := liveLab(t, nil)
	c := dial()
	wait, cancel := context.WithCancel(ctx)
	defer cancel()
	sub, err := c.Subscribe(wait, "idle", Cursor{}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	done := make(chan error, 1)
	go func() {
		_, err := sub.Next()
		done <- err
	}()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("subscription cancellation", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Next blocked after cancellation")
	}

	// 取消一条订阅不能连带关闭整条连接。源异常断开不能作为正常 EOF 报告。
	v, err := c.Watch(ctx, "video")
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	src, err := c.OpenStream(ctx, "video")
	if err != nil {
		t.Fatal(err)
	}
	src.Abort()
	if _, err := io.ReadAll(v); !errors.Is(err, ErrInterrupted) {
		t.Fatal("source abort", err)
	}
}
