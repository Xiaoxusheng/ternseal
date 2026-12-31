package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/live"
)

func startLiveCLI(t *testing.T, o options) string {
	t.Helper()
	s, history, err := listenLive(o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := errors.Join(<-done, history.Close()); err != nil {
			t.Error(err)
		}
	})
	return s.Addr().String()
}

func connectLiveCLI(t *testing.T, ctx context.Context, o options) *live.Client {
	t.Helper()
	cfg, err := clientTLS(o)
	if err != nil {
		t.Fatal(err)
	}
	c, err := live.Dial(ctx, o.addr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestLiveLANAccess(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	server := newLANServer(t)
	primary, reader, writer := newLANClient(t, server), newLANClient(t, server), newLANClient(t, server)
	pc, pf := lanCert(t, primary)
	rc, rf := lanCert(t, reader)
	wc, wf := lanCert(t, writer)
	lanCommand(t, server, "pair", pc, pf)
	lanCommand(t, server, "pair-client", "read-only", rc, rf)
	lanCommand(t, server, "pair-client", "read-write", wc, wf)

	t.Run("shared messages and media", func(t *testing.T) {
		// 普通服务正在使用 server.db，实时模式仍应可启动。
		startLAN(t, server)
		addr := startLiveCLI(t, server)
		primary.addr, reader.addr, writer.addr = addr, addr, addr
		if err := run(ctx, reader, []string{"publish", "room", "denied"}); !errors.Is(err, live.ErrDenied) {
			t.Fatal("read-only publish", err)
		}
		r, w := connectLiveCLI(t, ctx, reader), connectLiveCLI(t, ctx, writer)
		if _, err := r.OpenStream(ctx, "cam"); !errors.Is(err, live.ErrDenied) {
			t.Fatal("read-only stream", err)
		}

		lanCommand(t, primary, "publish", "room", "hello")
		sub, err := r.Subscribe(ctx, "room", live.Cursor{}, false)
		if err != nil {
			t.Fatal(err)
		}
		defer sub.Close()
		ev, err := sub.Next()
		if err != nil || ev.Cursor.Seq != 1 || string(ev.Data) != "hello" {
			t.Fatal("read-only subscribe", err)
		}
		if err := sub.Ack(); err != nil {
			t.Fatal(err)
		}
		view, err := r.Watch(ctx, "cam")
		if err != nil {
			t.Fatal(err)
		}
		defer view.Close()
		src, err := w.OpenStream(ctx, "cam")
		if err != nil {
			t.Fatal(err)
		}
		want := bytes.Repeat([]byte{0, 10, 13, 255}, live.MaxMedia/3)
		if err := sendLive(ctx, src, bytes.NewReader(want)); err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(view); err != nil || !bytes.Equal(got, want) {
			t.Fatal("read-only watch", err)
		}
	})

	lanCommand(t, server, "unpair-client", rf)
	reader.addr = startLiveCLI(t, server)
	cfg, err := clientTLS(reader)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := live.Dial(ctx, reader.addr, cfg); err == nil {
		defer c.Close()
		if _, err := c.Subscribe(ctx, "room", live.Cursor{}, false); err == nil {
			t.Fatal("revoked reader could replay messages")
		}
	}
}

func TestLiveCLIChatAndOutput(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	o := options{addr: "127.0.0.1:0", dir: t.TempDir()}
	lanCommand(t, o, "init")
	o.addr = startLiveCLI(t, o)
	c := connectLiveCLI(t, ctx, o)
	lanCommand(t, o, "publish", "room", "old")
	sub, err := c.Subscribe(ctx, "room", live.Cursor{}, true)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := chatLive(ctx, c, "room", sub, strings.NewReader("你好\r\n\n\xff"), &out); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(&out)
	for i, want := range []map[string]string{{"text": "你好"}, {"base64": "/w=="}} {
		var got map[string]string
		if err := dec.Decode(&got); err != nil {
			t.Fatal(err)
		}
		pos, err := live.ParseCursor(got["cursor"])
		if err != nil || pos.Seq != uint64(i+2) || len(got) != 2 {
			t.Fatal(got, err)
		}
		for k, v := range want {
			if got[k] != v {
				t.Fatal(got)
			}
		}
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		t.Fatal("unexpected chat output", err)
	}

	replay, err := c.Subscribe(ctx, "room", live.Cursor{}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer replay.Close()
	before := replay.Position()
	reader, writer := io.Pipe()
	reader.Close()
	defer writer.Close()
	if _, err := printLive(replay, writer); !errors.Is(err, io.ErrClosedPipe) || replay.Position() != before {
		t.Fatal("acknowledged despite output failure", err)
	}
}

func TestLiveCLIArguments(t *testing.T) {
	o := options{addr: "127.0.0.1:0", dir: t.TempDir()}
	for _, args := range [][]string{
		{"serve-live", "extra"}, {"publish", "room"}, {"subscribe"}, {"chat", "a", "b"}, {"watch"}, {"stream", "a", "b"},
	} {
		if err := run(t.Context(), o, args); err == nil || err.Error() != usage {
			t.Fatal(args, err)
		}
	}
	if err := run(t.Context(), o, []string{"subscribe", "room", "bad"}); !errors.Is(err, live.ErrInvalid) {
		t.Fatal(err)
	}
	if err := run(t.Context(), newLANServer(t), []string{"chat", "room"}); err == nil || !strings.Contains(err.Error(), "client state") {
		t.Fatal("allowed server to chat", err)
	}
}
