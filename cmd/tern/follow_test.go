package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/internal/localpki"
	"github.com/Xiaoxusheng/ternseal/live"
)

type followLog chan string

func (l followLog) Write(b []byte) (int, error) {
	select {
	case l <- string(b):
		return len(b), nil
	default:
		return 0, io.ErrShortWrite
	}
}

func (l followLog) read(t *testing.T, prefix string) string {
	t.Helper()
	select {
	case s := <-l:
		if !strings.HasPrefix(s, prefix) {
			t.Fatalf("got %q, want prefix %q", s, prefix)
		}
		return s
	case <-time.After(10 * time.Second):
		t.Fatalf("timeout waiting for %q", prefix)
	}
	return ""
}

func (l followLog) event(t *testing.T, want string) {
	t.Helper()
	var line struct{ Text string }
	if err := json.Unmarshal([]byte(l.read(t, "{")), &line); err != nil || line.Text != want {
		t.Fatalf("got %q want %q, err %v", line.Text, want, err)
	}
}

type followLab struct {
	t      *testing.T
	o      options
	h      *live.History
	stop   context.CancelFunc
	done   chan error
	denied atomic.Bool
}

func newFollowLab(t *testing.T) *followLab {
	t.Helper()
	dir := t.TempDir()
	if err := localpki.Generate(dir); err != nil {
		t.Fatal(err)
	}
	h, err := live.OpenHistory(filepath.Join(dir, "live.db"), "test", 2)
	if err != nil {
		t.Fatal(err)
	}
	l := &followLab{t: t, o: options{addr: "127.0.0.1:0", dir: dir, reconnect: true}, h: h}
	t.Cleanup(func() {
		l.offline()
		if err := h.Close(); err != nil {
			t.Error(err)
		}
	})
	l.online()
	return l
}
func (l *followLab) online() {
	l.t.Helper()
	cfg, err := localpki.Server(l.o.dir)
	if err != nil {
		l.t.Fatal(err)
	}
	s, err := live.Listen(l.o.addr, localpki.Host, cfg, l.h, func(*x509.Certificate, string, live.Action) bool { return !l.denied.Load() })
	if err != nil {
		l.t.Fatal(err)
	}
	l.o.addr = s.Addr().String()
	ctx, stop := context.WithCancel(l.t.Context())
	done := make(chan error, 1)
	l.stop, l.done = stop, done
	go func() { done <- s.Serve(ctx) }()
}
func (l *followLab) offline() {
	l.t.Helper()
	if l.stop == nil {
		return
	}
	l.stop()
	l.stop = nil
	if err := <-l.done; err != nil {
		l.t.Fatal(err)
	}
}

func (l *followLab) publish(s string) {
	l.t.Helper()
	if _, err := l.h.Publish("news", []byte(s)); err != nil {
		l.t.Fatal(err)
	}
}

func (l *followLab) start(cmd string, in io.Reader) (followLog, followLog, context.CancelFunc, <-chan error) {
	l.t.Helper()
	ctx, cancel := context.WithTimeout(l.t.Context(), 20*time.Second)
	l.t.Cleanup(cancel)
	out, diag := make(followLog, 32), make(followLog, 32)
	done := make(chan error, 1)
	o := l.o
	go func() { done <- followLive(ctx, o, cmd, "news", live.Cursor{}, in, out, diag) }()
	diag.read(l.t, "READY")
	return out, diag, cancel, done
}

func TestFollowReconnectAndCheckpoint(t *testing.T) {
	l := newFollowLab(t)
	l.o.checkpoint = "subscriber"
	l.publish("first")
	out, diag, cancel, done := l.start("subscribe", nil)
	out.event(t, "first")
	l.offline()
	diag.read(t, "RECONNECT")
	l.publish("offline")
	l.online()
	diag.read(t, "READY")
	out.event(t, "offline")
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	l.publish("next")
	out, diag, _, done = l.start("subscribe", nil)
	out.event(t, "next")
	l.offline()
	diag.read(t, "RECONNECT")
	for _, msg := range []string{"expired", "second", "third"} {
		l.publish(msg)
	}
	l.online()
	if err := <-done; !errors.Is(err, live.ErrGap) {
		t.Fatal("skipped missing history", err)
	}
}

func TestFollowChatAfterReconnect(t *testing.T) {
	l := newFollowLab(t)
	l.publish("before")
	in, writer := io.Pipe()
	defer in.Close()
	defer writer.Close()
	out, diag, _, done := l.start("chat", in)
	l.offline()
	diag.read(t, "RECONNECT")
	l.publish("during")
	l.online()
	diag.read(t, "READY")
	out.event(t, "during")
	if _, err := io.WriteString(writer, "from stdin\n"); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	out.event(t, "from stdin")
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestFollowWatchAfterInterruption(t *testing.T) {
	l := newFollowLab(t)
	out, diag, _, done := l.start("watch", nil)
	c := connectLiveCLI(t, t.Context(), l.o)
	for i, part := range []string{"first", "resumed"} {
		src, err := c.OpenStream(t.Context(), "news")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.WriteString(src, part); err != nil {
			t.Fatal(err)
		}
		if got := out.read(t, part); got != part {
			t.Fatal(got)
		}
		if i == 0 {
			src.Abort()
			diag.read(t, "RECONNECT")
			diag.read(t, "READY")
		} else if err = src.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestFollowRevocation(t *testing.T) {
	l := newFollowLab(t)
	_, diag, _, done := l.start("subscribe", nil)
	l.denied.Store(true)
	l.publish("revoked")
	if err := <-done; !errors.Is(err, live.ErrDenied) || len(diag) != 0 {
		t.Fatal("retried denied request", err)
	}
}

func TestFollowCheckpointScopeAndInvalidState(t *testing.T) {
	dir := t.TempDir()
	a := followScope("a", "topic", []byte("c"), [32]byte{1})
	cp, _, err := openCheckpoint(dir, "one", a)
	if err != nil {
		t.Fatal(err)
	}
	if err := cp.db.Close(); err != nil {
		t.Fatal(err)
	}
	for _, other := range [][32]byte{
		followScope("a", "topic", []byte("d"), [32]byte{1}),
		followScope("a", "topic", []byte("c"), [32]byte{2}),
		followScope("b", "topic", []byte("c"), [32]byte{1}),
		followScope("a", "other", []byte("c"), [32]byte{1}),
	} {
		if cp, _, err := openCheckpoint(dir, "one", other); !errors.Is(err, errScopeChanged) {
			if cp != nil {
				cp.db.Close()
			}
			t.Fatal("checkpoint scope mismatch", err)
		}
	}
	if _, _, err := openCheckpoint(dir, "../bad", a); !errors.Is(err, live.ErrInvalid) {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "follow-two.db"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openCheckpoint(dir, "two", a); !errors.Is(err, errBadCheckpoint) {
		t.Fatal(err)
	}
}

type brokenFollowOutput struct{}

func (brokenFollowOutput) Write([]byte) (int, error) { return 0, net.ErrClosed }

func TestFollowFailedOutputDoesNotAdvance(t *testing.T) {
	l := newFollowLab(t)
	l.o.checkpoint = "lost-output"
	l.publish("retry")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err := followLive(ctx, l.o, "subscribe", "news", live.Cursor{}, nil, brokenFollowOutput{}, io.Discard)
	if !errors.Is(err, errFollowLocal) || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("retried local failure: %v", err)
	}
	out, _, stop, done := l.start("subscribe", nil)
	out.event(t, "retry")
	stop()
	if err = <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestFollowCancelDuringBackoff(t *testing.T) {
	l := newFollowLab(t)
	_, diag, cancel, done := l.start("watch", nil)
	l.offline()
	diag.read(t, "RECONNECT")
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("retry did not stop after cancellation")
	}
}
