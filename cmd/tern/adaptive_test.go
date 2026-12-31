package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/live"
)

func abrPacket(cc byte) []byte {
	b := make([]byte, tsPacket)
	b[0], b[1], b[2], b[3] = 0x47, 0x01, 0x00, 0x10|cc
	return b
}

func TestAdaptiveFraming(t *testing.T) {
	id := [16]byte{1}
	var buf bytes.Buffer
	buf.Write(bytes.Repeat([]byte{0xff}, 305))
	if err := writeABR(&buf, id, 9, 1, abrPacket(4)); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()[305:]
	f := abrFeed{reader: bufio.NewReader(&buf), tier: 1}
	seg, err := f.read()
	if err != nil || seg.seq != 9 || seg.id != id || !bytes.Equal(seg.media, abrPacket(4)) {
		t.Fatal(seg.seq, err)
	}
	if _, err := f.read(); err != io.EOF {
		t.Fatal("unclean end", err)
	}
	for _, n := range []int{abrHeader, abrHeader + 2, len(raw) - 1} {
		f := abrFeed{reader: bufio.NewReader(bytes.NewReader(raw[:n])), tier: 1}
		if _, err := f.read(); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatal(n, err)
		}
	}
	for _, n := range []uint32{0, 1, abrLimit + 1, ^uint32(0)} {
		bad := bytes.Clone(raw)
		binary.BigEndian.PutUint32(bad[32:36], n)
		f := abrFeed{reader: bufio.NewReader(bytes.NewReader(bad)), tier: 1}
		if _, err := f.read(); !errors.Is(err, live.ErrInvalid) {
			t.Fatal("accepted length", n, err)
		}
	}
	wrong := abrFeed{reader: bufio.NewReader(bytes.NewReader(raw)), tier: 0}
	if _, err := wrong.read(); !errors.Is(err, live.ErrInvalid) {
		t.Fatal("wrong tier", err)
	}
}

func TestAdaptiveRateAndContinuity(t *testing.T) {
	var p abrPlayback
	seg := abrSegment{media: make([]byte, 24000), elapsed: 50 * time.Millisecond}
	for _, want := range []int{0, 0, 1} {
		if got := p.choose(0, seg); got != want {
			t.Fatal(got, want)
		}
	}
	seg.elapsed = 400 * time.Millisecond
	if got := p.choose(1, seg); got != 0 {
		t.Fatal("missed fallback", got)
	}
	seg.elapsed = 125 * time.Millisecond
	for range 5 {
		if p.choose(0, seg) != 0 {
			t.Fatal("upgraded on slow link")
		}
	}
	var out bytes.Buffer
	for seq, cc := range []byte{15, 8, 14} {
		if err := p.output(abrSegment{seq: uint64(seq + 1), media: abrPacket(cc)}, &out); err != nil {
			t.Fatal(err)
		}
	}
	for i, want := range []byte{15, 0, 1} {
		if got := out.Bytes()[i*tsPacket+3] & 15; got != want {
			t.Fatal(i, got)
		}
	}
	if err := p.output(abrSegment{seq: 4, media: make([]byte, tsPacket)}, &out); !errors.Is(err, live.ErrInvalid) {
		t.Fatal(err)
	}
}

func TestAdaptiveLimits(t *testing.T) {
	for _, name := range []string{"", ".", "..", "room/name", strings.Repeat("a", 92)} {
		if err := runAdaptive(t.Context(), options{}, "watch-adaptive", []string{name}); !errors.Is(err, live.ErrInvalid) {
			t.Fatal(name, err)
		}
	}
	if err := abrBackoff(t.Context(), live.ErrDenied, 0); !errors.Is(err, live.ErrDenied) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := abrBackoff(ctx, live.ErrSlow, 1); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestAdaptiveOverQUIC(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	o := options{dir: t.TempDir(), addr: "127.0.0.1:0"}
	lanCommand(t, o, "init")
	o.addr = startLiveCLI(t, o)
	var pub abrPublisher
	if err := pub.open(ctx, o, "event"); err != nil {
		t.Fatal(err)
	}
	defer pub.abort()
	c := connectLiveCLI(t, ctx, o)
	for tier, src := range pub.sources {
		feed, err := openFeed(ctx, c, "event", tier)
		if err != nil {
			t.Fatal(err)
		}
		defer feed.viewer.Close()
		b := bytes.Repeat(abrPacket(1), 250)
		if err := writeABR(src, [16]byte{2}, 4, tier, b); err != nil {
			t.Fatal(err)
		}
		seg, err := feed.read()
		if err != nil || seg.seq != 4 || !bytes.Equal(b, seg.media) {
			t.Fatal(tier, err)
		}
		if err := src.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := feed.read(); err != io.EOF {
			t.Fatal(tier, err)
		}
	}
}

// 可选外部编码器验收，不要求普通 Go 用户先安装编解码工具。
func abrSample(t *testing.T, ctx context.Context, frames int) *os.File {
	t.Helper()
	if testing.Short() {
		t.Skip("external transcoding")
	}
	for _, name := range []string{"ffmpeg", "ffprobe"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skip("requires FFmpeg and ffprobe")
		}
	}

	dir := t.TempDir()
	input := filepath.Join(dir, "sample.ts")
	gen := exec.CommandContext(ctx, "ffmpeg", "-v", "error", "-f", "lavfi", "-i", "testsrc2=size=640x360:rate=24", "-frames:v", fmt.Sprint(frames), "-an", "-threads", "1", "-c:v", "libx264", "-bf", "0", "-g", "12", "-f", "mpegts", input)
	if out, err := gen.CombinedOutput(); err != nil {
		if bytes.Contains(out, []byte("Unknown encoder")) {
			t.Skip("requires libx264")
		}
		t.Fatal(err, string(out))
	}
	f, err := os.Open(input)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}
func abrCheckFrames(t *testing.T, ctx context.Context, ts io.Reader, frames int) {
	t.Helper()
	probe := exec.CommandContext(ctx, "ffprobe", "-v", "error", "-f", "mpegts", "-select_streams", "v:0", "-count_frames", "-show_entries", "stream=nb_read_frames", "-of", "csv=p=0", "pipe:0")
	probe.Stdin = ts
	out, err := probe.CombinedOutput()
	if err != nil || len(strings.Fields(string(out))) == 0 {
		t.Fatal(err, string(out))
	}
	for _, value := range strings.Fields(string(out)) {
		if value != fmt.Sprint(frames) {
			t.Fatal("decode error or frame count", string(out))
		}
	}
}

func TestAdaptiveFFmpeg(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	dir := t.TempDir()
	f := abrSample(t, ctx, 36)

	if out, err := abrEncoder(ctx, f, dir).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	var p abrPlayback
	var mixed bytes.Buffer
	for i, tier := range []int{0, 1, 0} {
		seq, bodies, err := abrPair(dir, uint64(i))
		if err != nil || seq != uint64(i+1) || bytes.Equal(bodies[0], bodies[1]) {
			t.Fatal(i, seq, err)
		}
		if err = p.output(abrSegment{seq: seq, media: bodies[tier]}, &mixed); err != nil {
			t.Fatal(err)
		}
	}
	abrCheckFrames(t, ctx, &mixed, 36)
}

// 只在本地回环通信。先确认观察者就绪，再开始发送，以免与加入时间争用。
type abrMonitor struct {
	bytes.Buffer
	started chan struct{}
}

func (w *abrMonitor) Write(b []byte) (int, error) {
	if w.Len() == 0 {
		close(w.started)
	}
	return w.Buffer.Write(b)
}

func TestAdaptiveCommandsFFmpeg(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	f := abrSample(t, ctx, 84)
	o := options{dir: t.TempDir(), addr: "127.0.0.1:0"}
	lanCommand(t, o, "init")
	o.addr = startLiveCLI(t, o)
	status := abrMonitor{started: make(chan struct{})}
	body := abrMonitor{started: make(chan struct{})}
	done, source := make(chan error, 1), make(chan error, 1)
	go func() {
		var p abrPlayback
		done <- p.play(ctx, o, "demo", &body, &status)
	}()
	select {
	case <-status.started:
	case err := <-done:
		t.Fatal("watch failed", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	start := time.Now()
	go func() { source <- publishAdaptive(ctx, o, "demo", f) }()
	select {
	case <-body.started:
		t.Log("first segment", time.Since(start))
	case err := <-source:
		t.Fatal("source ended before playback", err)
	case err := <-done:
		t.Fatal("viewer ended early", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := <-source; err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(status.String(), "adaptive tier 1") {
		t.Fatal("no upgrade", status.String())
	}
	abrCheckFrames(t, ctx, &body.Buffer, 84)
}

type abrReady chan struct{}

func (r abrReady) Write(b []byte) (int, error) {
	if strings.TrimSpace(string(b)) == "READY" {
		select {
		case r <- struct{}{}:
		default:
		}
	}
	return len(b), nil
}

func TestAdaptiveReconnect(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	o := options{dir: t.TempDir(), addr: "127.0.0.1:0"}
	lanCommand(t, o, "init")
	o.addr = startLiveCLI(t, o)
	ready := make(abrReady, 1)
	body := abrMonitor{started: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- watchAdaptive(ctx, o, "rejoin", &body, ready) }()
	var pub abrPublisher
	defer pub.abort()
	for round := range 2 {
		select {
		case <-ready:
		case err := <-done:
			t.Fatal("viewer stopped", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		if err := pub.open(ctx, o, "rejoin"); err != nil {
			t.Fatal(err)
		}
		// 重连后重发上一段，观看端必须去重。
		for i := 0; i <= round; i++ {
			if err := writeABR(pub.sources[0], [16]byte{3}, uint64(i+1), 0, abrPacket(byte(i))); err != nil {
				t.Fatal(err)
			}
		}
		if round == 0 {
			select {
			case <-body.started:
			case err := <-done:
				t.Fatal("viewer stopped early", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			pub.abort()
		}
	}
	if err := pub.sources[0].Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body.Bytes(), append(abrPacket(0), abrPacket(1)...)) {
		t.Fatal("segment lost or duplicated after reconnect")
	}
}
