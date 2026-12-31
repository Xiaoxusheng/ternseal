package live

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/internal/link"
	"github.com/Xiaoxusheng/ternseal/internal/localpki"
	"github.com/quic-go/quic-go"
)

func TestLiveFrameBounds(t *testing.T) {
	for _, tc := range []struct {
		k byte
		n uint32
	}{
		{0, 1}, {publish, 2}, {publish, maxFrame + 1}, {watch, 0}, {stream, maxTopic + 2},
		{subscribe, maxTopic + 26}, {tail, maxTopic + 2}, {ready, 23}, {ack, 25}, {event, 24},
		{event, 25 + MaxMessage}, {data, 0}, {data, MaxMedia + 1}, {end, 1}, {ping, 1}, {failure, 0},
	} {
		// 不提供正文，超限帧必须在读正文之前被拒绝。
		header := binary.BigEndian.AppendUint32([]byte{tc.k}, tc.n)
		if _, _, err := frame(bytes.NewReader(header)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("kind=%d size=%d: %v", tc.k, tc.n, err)
		}
	}
	short := []byte{data, 0, 0, 0, 2, 4}
	if _, _, err := frame(bytes.NewReader(short)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("truncated data", err)
	}
	for _, name := range []string{"", ".", "..", "a/b", "a b", "a\x00", "通知", strings.Repeat("x", 97)} {
		if _, _, err := parseOpen(tail, opener(name, nil)); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid topic accepted", name)
		}
	}
	for _, text := range []string{"", strings.Repeat("0", 48), strings.Repeat("a", 49), strings.Repeat("z", 48)} {
		if _, err := ParseCursor(text); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid cursor accepted", text)
		}
	}
}

func TestLiveRejectTrailingPublishAndWrongAck(t *testing.T) {
	ctx, dial := liveLab(t, nil)
	c := dial()
	st, err := c.conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = send(st, publish, opener("room", []byte("uncommitted"))); err != nil {
		t.Fatal(err)
	}
	if err = send(st, end, nil); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if k, b, err := read(st); err != nil || k != failure || b[0] != reason(ErrInvalid) {
		t.Fatal(k, b, err)
	}
	// 多余字节使整个操作无效，同一连接上的有效发布仍从 1 开始。
	pos, err := c.Publish(ctx, "room", []byte("valid"))
	if err != nil || pos.Seq != 1 {
		t.Fatal(pos, err)
	}
	sub, err := c.Subscribe(ctx, "room", Cursor{}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	if e, err := sub.Next(); err != nil || e.Cursor != pos {
		t.Fatal(e, err)
	}
	if err = send(sub.x.st, ack, sub.Position().encode()); err != nil {
		t.Fatal(err)
	}
	if k, b, err := read(sub.x.st); err != nil || k != failure || b[0] != reason(ErrInvalid) {
		t.Fatal(k, b, err)
	}
}

func TestLiveSeparatesALPNAndStopsIdleStreams(t *testing.T) {
	dir := t.TempDir()
	if err := localpki.Generate(dir); err != nil {
		t.Fatal(err)
	}
	sc, err := localpki.Server(dir)
	if err != nil {
		t.Fatal(err)
	}
	cc, err := localpki.Client(dir)
	if err != nil {
		t.Fatal(err)
	}
	h := historyForTest(t, filepath.Join(dir, "live.db"), 2)
	srv, err := Listen("127.0.0.1:0", localpki.Host, sc, h, func(*x509.Certificate, string, Action) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	serverCtx, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(serverCtx) }()
	other, err := link.Credentials(cc, cc.ServerName, "tern/1-d01", false)
	if err != nil {
		t.Fatal(err)
	}
	addr := srv.Addr().String()
	if wrong, err := quic.DialAddr(ctx, addr, other, liveConfig(false)); err == nil {
		wrong.CloseWithError(0, "")
		t.Fatal("accepted ordinary protocol on live port")
	}
	c, err := Dial(ctx, addr, cc)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	sub, err := c.Subscribe(ctx, "idle", Cursor{}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	v, err := c.Watch(ctx, "waiting")
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	src, err := c.OpenStream(ctx, "paused")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Abort()
	stop()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("idle streams prevented shutdown")
	}
}
