package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"github.com/Xiaoxusheng/ternseal/live"
)

// 两档共用一次解码、同样的时钟、分辨率及封闭 GOP。只有发布端依赖 FFmpeg。
const (
	abrLimit  = 256 << 10
	abrMagic  = "TSABR01\x00"
	abrHeader = 8 + 16 + 8 + 4 + 1
	tsPacket  = 188
)

var abrName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,91}$`)

func runAdaptive(ctx context.Context, o options, cmd string, args []string) error {
	if len(args) != 1 || (cmd != "watch-adaptive" && cmd != "stream-adaptive") {
		return errors.New(usage)
	}
	if o.role == "server" {
		return errors.New("use the client state directory")
	}
	name := args[0]
	if !abrName.MatchString(name) || name == "." || name == ".." {
		return live.ErrInvalid
	}
	if cmd == "stream-adaptive" {
		return publishAdaptive(ctx, o, name, os.Stdin)
	}
	return watchAdaptive(ctx, o, name, os.Stdout, os.Stderr)
}

func abrTopic(name string, tier int) string { return name + ".abr" + strconv.Itoa(tier) }

func abrDial(ctx context.Context, o options, name string, scope *[32]byte) (*live.Client, error) {
	cfg, err := clientTLS(o)
	if err != nil {
		return nil, err
	}
	dialCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	c, err := live.Dial(dialCtx, o.addr, cfg)
	if err != nil {
		return nil, err
	}
	id := followScope(o.addr, name, cfg.Certificates[0].Certificate[0], c.ServerFingerprint())
	if *scope != ([32]byte{}) && *scope != id {
		c.Close()
		return nil, errScopeChanged
	}
	*scope = id
	return c, nil
}

// 连续失败有界退避。新会话不自动接管已经由他人占用的频道。
func abrBackoff(ctx context.Context, err error, n int) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if n >= 7 || !live.Retryable(err) {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(250 * time.Millisecond << min(n, 4)):
		return nil
	}
}

type abrPublisher struct {
	scope   [32]byte
	client  *live.Client
	sources [2]*live.Source
}

func (p *abrPublisher) abort() {
	for _, s := range p.sources {
		if s != nil {
			s.Abort()
		}
	}
	if p.client != nil {
		p.client.Close()
	}
	*p = abrPublisher{scope: p.scope}
}

func (p *abrPublisher) open(ctx context.Context, o options, name string) error {
	rejoining := p.scope != ([32]byte{})
	for n := 0; ; n++ {
		c, err := abrDial(ctx, o, name, &p.scope)
		if err == nil {
			p.client = c
			for tier := range p.sources {
				p.sources[tier], err = c.OpenStream(ctx, abrTopic(name, tier))
				if err != nil {
					break
				}
			}
		}
		if err == nil {
			return nil
		}
		p.abort()
		// 掉线后旧源可能仍在等待 30 秒读超时。仅对本场重连短暂等待，绝不抢占其他源。
		if rejoining && errors.Is(err, live.ErrBusy) && n < 12 {
			if e := abrBackoff(ctx, live.ErrInterrupted, min(n, 4)); e != nil {
				return e
			}
			continue
		}
		if err = abrBackoff(ctx, err, n); err != nil {
			return err
		}
	}
}

func abrEncoder(ctx context.Context, in *os.File, dir string) *exec.Cmd {
	// 输入只允许本地管道，频道名不传给外部程序。临时 TS 发布后才可见。
	cmd := exec.CommandContext(ctx, "ffmpeg",
		"-hide_banner", "-loglevel", "error", "-nostdin", "-filter_complex_threads", "2", "-threads", "2",
		"-re", "-probesize", "131072", "-analyzeduration", "100000", "-protocol_whitelist", "pipe", "-i", "pipe:0",
		"-filter_complex", "[0:v:0]fps=24,scale=640:360:force_original_aspect_ratio=decrease:force_divisible_by=2,pad=640:360:(ow-iw)/2:(oh-ih)/2,setsar=1,format=yuv420p,split=2[lo][hi]",
		"-map", "[lo]", "-map", "[hi]", "-an", "-c:v", "libx264", "-threads:v", "1", "-preset", "veryfast",
		"-tune", "zerolatency", "-flags", "+cgop", "-bf", "0", "-sc_threshold", "0", "-g", "12", "-keyint_min", "12",
		"-b:v:0", "300k", "-maxrate:v:0", "350k", "-bufsize:v:0", "180k",
		"-b:v:1", "1200k", "-maxrate:v:1", "1350k", "-bufsize:v:1", "700k",
		"-f", "hls", "-hls_time", "0.5", "-hls_list_size", "3", "-hls_delete_threshold", "1",
		"-hls_flags", "delete_segments+temp_file+independent_segments", "-var_stream_map", "v:0 v:1",
		"-hls_segment_filename", "s%v-%09d.ts", "v%v.m3u8")
	cmd.Dir = dir
	cmd.Stdin = in
	return cmd
}

// 等候两份同序成品。发送跟不上时，从滚动窗口中最早的完整一对恢复。
func abrPair(dir string, after uint64) (uint64, [2][]byte, error) {
	var bodies [2][]byte
	files, err := os.ReadDir(dir)
	if err != nil {
		return 0, bodies, err
	}
pairs:
	for _, entry := range files {
		name := entry.Name()
		var index uint64
		if _, err = fmt.Sscanf(name, "s0-%d.ts", &index); err != nil || name != fmt.Sprintf("s0-%09d.ts", index) || index < after {
			continue
		}
		for tier := range bodies {
			path := filepath.Join(dir, fmt.Sprintf("s%d-%09d.ts", tier, index))
			f, e := os.Open(path)
			if errors.Is(e, os.ErrNotExist) {
				continue pairs
			}
			if e != nil {
				return 0, bodies, e
			}
			b, e := io.ReadAll(io.LimitReader(f, abrLimit+1))
			if e = errors.Join(e, f.Close()); e != nil {
				return 0, bodies, e
			}
			if len(b) == 0 || len(b) > abrLimit || len(b)%tsPacket != 0 {
				return 0, bodies, live.ErrInvalid
			}
			bodies[tier] = b
		}
		return index + 1, bodies, nil
	}
	return 0, bodies, nil
}

func writeABR(w io.Writer, id [16]byte, seq uint64, tier int, b []byte) error {
	var h [abrHeader]byte
	copy(h[:8], abrMagic)
	copy(h[8:24], id[:])
	binary.BigEndian.PutUint64(h[24:32], seq)
	binary.BigEndian.PutUint32(h[32:36], uint32(len(b)))
	h[36] = byte(tier)
	for _, data := range [][]byte{h[:], b} {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n != len(data) {
			return io.ErrShortWrite
		}
	}
	return nil
}

func publishAdaptive(ctx context.Context, o options, name string, in *os.File) (err error) {
	var id [16]byte
	if _, err = rand.Read(id[:]); err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "ternseal-media-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	var pub abrPublisher
	if err = pub.open(ctx, o, name); err != nil {
		return err
	}
	defer pub.abort()
	encCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := abrEncoder(encCtx, in, dir)
	if err = cmd.Start(); err != nil {
		return fmt.Errorf("start ffmpeg: %w", err)
	}
	done := make(chan error, 1)
	go func(ch chan<- error) { ch <- cmd.Wait() }(done)
	defer func() {
		cancel()
		if done != nil {
			<-done
		}
	}()
	fmt.Fprintln(os.Stderr, "READY")
	var last uint64
	failures := 0
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		var e error
		if done != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-pub.sources[0].Context().Done():
				e = context.Cause(pub.sources[0].Context())
			case <-pub.sources[1].Context().Done():
				e = context.Cause(pub.sources[1].Context())
			case err = <-done:
				done = nil
				if err != nil {
					return fmt.Errorf("ffmpeg could not encode the input: %w", err)
				}
			case <-tick.C:
			}
		}
		if e == nil {
			seq, bodies, readErr := abrPair(dir, last)
			if readErr != nil {
				return readErr
			}
			if seq == 0 {
				if done == nil {
					if last == 0 {
						return errors.New("ffmpeg produced no video")
					}
					return errors.Join(pub.sources[0].Close(), pub.sources[1].Close())
				}
				continue
			}
			for tier, source := range pub.sources {
				e = writeABR(source, id, seq, tier, bodies[tier])
				if e != nil {
					break
				}
			}
			if e == nil {
				last = seq
				failures = 0
				continue
			}
		}
		pub.abort()
		if err = abrBackoff(ctx, e, failures); err != nil {
			return err
		}
		failures++
		if err = pub.open(ctx, o, name); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "reconnected publisher")
	}
}

// 新观看者可能从任意 DATA 块加入。只在第一段扫描同步字，之后严格按长度解帧。
type abrFeed struct {
	viewer *live.Viewer
	reader *bufio.Reader
	tier   int
	synced bool
}

func openFeed(ctx context.Context, c *live.Client, name string, tier int) (*abrFeed, error) {
	v, err := c.Watch(ctx, abrTopic(name, tier))
	if err != nil {
		return nil, err
	}
	return &abrFeed{viewer: v, reader: bufio.NewReader(v), tier: tier}, nil
}

type abrSegment struct {
	id      [16]byte
	seq     uint64
	media   []byte
	elapsed time.Duration
}

func (f *abrFeed) read() (abrSegment, error) {
	var seg abrSegment
	if !f.synced {
		for discarded := 0; ; discarded++ {
			if discarded > abrLimit {
				return seg, live.ErrInvalid
			}
			magic, err := f.reader.Peek(len(abrMagic))
			if err != nil {
				if err == io.EOF && (discarded > 0 || len(magic) > 0) {
					err = io.ErrUnexpectedEOF
				}
				return seg, err
			}
			if bytes.Equal(magic, []byte(abrMagic)) {
				break
			}
			f.reader.Discard(1)
		}
	}
	var h [abrHeader]byte
	if _, err := io.ReadFull(f.reader, h[:]); err != nil {
		return seg, err
	}
	start := time.Now()
	seg.id = [16]byte(h[8:24])
	seg.seq = binary.BigEndian.Uint64(h[24:32])
	n := binary.BigEndian.Uint32(h[32:36])
	if string(h[:8]) != abrMagic || seg.seq == 0 || n == 0 || n > abrLimit || n%tsPacket != 0 || int(h[36]) != f.tier {
		return seg, live.ErrInvalid
	}
	seg.media = make([]byte, n)
	if _, err := io.ReadFull(f.reader, seg.media); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return seg, err
	}
	seg.elapsed = time.Since(start)
	f.synced = true
	return seg, nil
}

// 切档后同一 PID 的包数量通常不同。重新接续连续计数，保留 PTS、PCR 和编码内容。
type abrPlayback struct {
	readStarted bool
	scope       [32]byte
	id          [16]byte
	last        uint64
	cc          map[uint16]byte
	good        int
}

func (p *abrPlayback) output(seg abrSegment, out io.Writer) error {
	if len(seg.media) == 0 || len(seg.media)%tsPacket != 0 {
		return live.ErrInvalid
	}
	if p.cc == nil {
		p.cc = make(map[uint16]byte)
	}
	for i := 0; i < len(seg.media); i += tsPacket {
		packet := seg.media[i : i+tsPacket]
		if packet[0] != 0x47 || packet[1]&0x80 != 0 || packet[3]&0x30 == 0 {
			return live.ErrInvalid
		}
		pid := binary.BigEndian.Uint16(packet[1:3]) & 0x1fff
		if pid == 0x1fff {
			continue
		}
		if prev, ok := p.cc[pid]; ok {
			if packet[3]&0x10 != 0 {
				prev++
			}
			packet[3] = (packet[3] & 0xf0) | (prev & 15)
		}
		p.cc[pid] = packet[3] & 15
	}
	if p.last > 0 && p.last+1 != seg.seq {
		fmt.Fprintf(os.Stderr, "skipped %d video segments\n", seg.seq-p.last-1)
	}
	n, err := out.Write(seg.media)
	if err != nil {
		return fmt.Errorf("video output failed: %v", err)
	}
	if n != len(seg.media) {
		return io.ErrShortWrite
	}
	p.id, p.last = seg.id, seg.seq
	return nil
}

// 用完整分段的接收耗时估计可用速率。降档优先，连续三段有余量才升档。
func (p *abrPlayback) choose(tier int, seg abrSegment) int {
	bps := float64(len(seg.media)*8) / max(seg.elapsed, time.Millisecond).Seconds()
	if tier == 1 {
		p.good = 0
		if seg.elapsed > 380*time.Millisecond || bps < 1_600_000 {
			return 0
		}
		return 1
	}
	if seg.elapsed < 300*time.Millisecond && bps >= 2_100_000 {
		p.good++
		if p.good >= 3 {
			p.good = 0
			return 1
		}
	} else {
		p.good = 0
	}
	return 0
}

func (p *abrPlayback) play(ctx context.Context, o options, name string, out, diag io.Writer) error {
	c, err := abrDial(ctx, o, name, &p.scope)
	if err != nil {
		return err
	}
	defer c.Close()
	cur, err := openFeed(ctx, c, name, 0)
	if err != nil {
		return err
	}
	var next *abrFeed
	defer func() {
		cur.viewer.Close()
		if next != nil {
			next.viewer.Close()
		}
	}()
	fmt.Fprintln(diag, "READY")
	p.good = 0
	for {
		// 首次可先看后推。重连或切档后若发布端已离开，不会因中继的空闲心跳永久等待。
		var timer *time.Timer
		if p.readStarted {
			v := cur.viewer
			timer = time.AfterFunc(12*time.Second, func() { v.Close() })
		}
		seg, err := cur.read()
		p.readStarted = true
		if timer != nil && !timer.Stop() {
			return live.ErrInterrupted
		}
		if err == io.EOF {
			if p.last == 0 {
				return errors.New("no complete adaptive segment received")
			}
			return nil
		}
		if err != nil {
			return err
		}
		if p.last != 0 && p.id != seg.id {
			return errors.New("adaptive video session changed")
		}
		if seg.seq <= p.last {
			continue
		}
		if err = p.output(seg, out); err != nil {
			return err
		}
		if next != nil {
			// 并行订阅一段，避免新频道还未就绪就丢弃旧频道，也避免在最后一段切入空房间。
			cur.viewer.Close()
			cur, next = next, nil
			fmt.Fprintf(diag, "adaptive tier %d\n", cur.tier)
			continue
		}
		target := p.choose(cur.tier, seg)
		if target == cur.tier {
			continue
		}
		next, err = openFeed(ctx, c, name, target)
		if err != nil {
			if errors.Is(err, live.ErrCapacity) {
				continue
			}
			return err
		}
	}
}

func watchAdaptive(ctx context.Context, o options, name string, out, diag io.Writer) error {
	var p abrPlayback
	failures := 0
	for {
		before := p.last
		err := p.play(ctx, o, name, out, diag)
		if err == nil {
			return nil
		}
		if before != p.last {
			failures = 0
		}
		if err = abrBackoff(ctx, err, failures); err != nil {
			return err
		}
		failures++
		fmt.Fprintln(diag, "reconnecting viewer at low tier")
	}
}
