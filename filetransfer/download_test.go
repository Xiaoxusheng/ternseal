package filetransfer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
)

// 模拟可并发读取的不可变对象，单独测量每次读取固定等待带来的开销。
type downloadPeer struct {
	Peer
	values map[string][]byte
	delay  time.Duration
}

func (p *downloadPeer) Read(ctx context.Context, path string) (wire.Message, error) {
	if p.delay > 0 && strings.HasPrefix(path, chunk) {
		select {
		case <-ctx.Done():
			return wire.Message{}, ctx.Err()
		case <-time.After(p.delay):
		}
	}
	v, ok := p.values[path]
	if !ok {
		return wire.Message{}, errors.New("unexpected read")
	}
	return wire.Message{Code: wire.Value, Fields: map[byte][]byte{wire.Format: {1}}, Body: v}, nil
}

func downloadFixture(t testing.TB, data []byte) (*downloadPeer, string, manifest) {
	t.Helper()
	p := &downloadPeer{values: map[string][]byte{info: []byte(signature)}}
	m := manifest{Version: 1, Bytes: int64(len(data)), SHA256: digest(data), Chunks: []string{}}
	for len(data) > 0 {
		n := min(ChunkSize, len(data))
		b := data[:n]
		h := digest(b)
		m.Chunks = append(m.Chunks, h)
		p.values[target(chunk, h)] = b
		data = data[n:]
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	id := digest(raw)
	p.values[target(index, id)] = raw
	return p, id, m
}

func BenchmarkDownload(b *testing.B) {
	data := bytes.Repeat([]byte{7}, 8*ChunkSize)
	for i := range 8 {
		data[i*ChunkSize] = byte(i)
	}
	p, id, _ := downloadFixture(b, data)
	for _, d := range []time.Duration{0, 20 * time.Millisecond} {
		for _, w := range []int{1, 3} {
			b.Run(fmt.Sprintf("%s/window%d", d, w), func(b *testing.B) {
				p.delay = d
				cache, dst := b.TempDir(), filepath.Join(b.TempDir(), "out")
				b.ReportAllocs()
				b.SetBytes(int64(len(data)))
				for b.Loop() {
					r, err := (DownloadOptions{Window: w}).Download(b.Context(), p, id, dst, cache, nil)
					if err != nil || r.Reused != 0 {
						b.Fatal(r, err)
					}
					if err = os.Remove(dst); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

type hookedPeer struct {
	Peer
	onRead func(context.Context, string) error
}

func (p hookedPeer) Read(ctx context.Context, path string) (wire.Message, error) {
	if err := p.onRead(ctx, path); err != nil {
		return wire.Message{}, err
	}
	return p.Peer.Read(ctx, path)
}

const downloadWindow = 3

// 第二块必须能先开始，但进度回调只能看到按清单顺序写入的缓存。
func TestPrefetchOrderAndReuse(t *testing.T) {
	data := make([]byte, 3*ChunkSize+7)
	data[ChunkSize] = 1 // 第 1、3 块相同
	p, id, m := downloadFixture(t, data)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cache, dst := t.TempDir(), filepath.Join(t.TempDir(), "out")
	dir := filepath.Join(cache, digest([]byte(id+dst)))
	second := make(chan struct{})
	var firstReads atomic.Int32
	peer := hookedPeer{p, func(ctx context.Context, path string) error {
		switch path {
		case target(chunk, m.Chunks[0]):
			firstReads.Add(1)
			select {
			case <-second:
			case <-ctx.Done():
				return ctx.Err()
			}
		case target(chunk, m.Chunks[1]):
			close(second)
		}
		return nil
	}}
	seen := 0
	r, err := (DownloadOptions{Window: downloadWindow}).Download(ctx, peer, id, dst, cache, func(done, total int) {
		seen++
		if done != seen || total != 4 {
			t.Fatal("progress", done, total)
		}
		if _, err := os.Stat(filepath.Join(dir, m.Chunks[done-1])); err != nil {
			t.Fatal(err)
		}
		if done == 1 {
			if _, err := os.Stat(filepath.Join(dir, m.Chunks[1])); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("early cache write")
			}
		}
	})
	if err != nil || r.Reused != 1 || seen != 4 || firstReads.Load() != 1 {
		t.Fatal(r, err, seen, firstReads.Load())
	}
	if got, err := os.ReadFile(dst); err != nil || !bytes.Equal(got, data) {
		t.Fatal("file mismatch", err)
	}
}

func TestPrefetchStopsAndResumes(t *testing.T) {
	data := make([]byte, (downloadWindow+1)*ChunkSize)
	for i := range downloadWindow + 1 {
		data[i*ChunkSize] = byte(i)
	}
	p, id, m := downloadFixture(t, data)
	cache, dst := t.TempDir(), filepath.Join(t.TempDir(), "out")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var started, finished atomic.Int32
	full := make(chan struct{})
	peer := hookedPeer{p, func(ctx context.Context, path string) error {
		if !strings.HasPrefix(path, chunk) {
			return nil
		}
		defer finished.Add(1)
		if started.Add(1) == downloadWindow {
			close(full)
		}
		if path == target(chunk, m.Chunks[0]) {
			select {
			case <-full:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		<-ctx.Done()
		return ctx.Err()
	}}
	_, err := (DownloadOptions{Window: downloadWindow}).Download(ctx, peer, id, dst, cache, func(done, total int) { cancel() })
	if !errors.Is(err, context.Canceled) || started.Load() != downloadWindow || finished.Load() != downloadWindow {
		t.Fatal(err, started.Load(), finished.Load())
	}
	if _, err = os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("early publication")
	}
	r, err := (DownloadOptions{Window: downloadWindow}).Download(t.Context(), p, id, dst, cache, nil)
	if err != nil || r.Reused != 1 || r.SHA256 != m.SHA256 {
		t.Fatal(r, err)
	}
}

func TestDuplicateUploadProbesOnce(t *testing.T) {
	p := newPeer(t)
	probes := 0
	peer := hookedPeer{p, func(_ context.Context, path string) error {
		if strings.HasPrefix(path, probe) {
			probes++
		}
		return nil
	}}
	src := testSource(t, make([]byte, 3*ChunkSize))
	r, err := Upload(t.Context(), peer, src, nil)
	if err != nil || probes != 1 || r.Reused != 2 || p.writes != 2 {
		t.Fatal(err, probes, r, p.writes)
	}
}

func TestReuseMatchingBlocks(t *testing.T) {
	data := make([]byte, 3*ChunkSize+5)
	data[ChunkSize] = 1
	data[2*ChunkSize] = 2
	p, id, m := downloadFixture(t, data)
	for _, window := range []int{0, 4} {
		t.Run(fmt.Sprintf("window%d", window), func(t *testing.T) {
			old := bytes.Clone(data[:3*ChunkSize])
			old[ChunkSize]++
			path := testSource(t, old)
			var reads atomic.Int32
			peer := hookedPeer{p, func(_ context.Context, path string) error {
				if strings.HasPrefix(path, chunk) {
					reads.Add(1)
					if path != target(chunk, m.Chunks[1]) && path != target(chunk, m.Chunks[3]) {
						return errors.New("matching block fetched")
					}
				}
				return nil
			}}
			opts := DownloadOptions{ReuseFile: path, Window: window}
			dst := filepath.Join(t.TempDir(), "out")
			r, err := opts.Download(t.Context(), peer, id, dst, t.TempDir(), nil)
			if err != nil || r.Reused != 2 || reads.Load() != 2 {
				t.Fatal(err, r, reads.Load())
			}
			if got, err := os.ReadFile(dst); err != nil || !bytes.Equal(got, data) {
				t.Fatal("new file mismatch", err)
			}
			if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, old) {
				t.Fatal("old file changed", err)
			}
		})
	}
}

func TestDownloadRejectsInvalidInputs(t *testing.T) {
	p, id, m := downloadFixture(t, make([]byte, ChunkSize+7))
	cache, dst := t.TempDir(), filepath.Join(t.TempDir(), "out")
	for _, o := range []DownloadOptions{{Window: -1}, {Window: 5}, {ReuseFile: cache}, {ReuseFile: dst}} {
		if _, err := o.Download(t.Context(), p, id, dst, cache, nil); err == nil {
			t.Fatal("accepted invalid options", o)
		}
	}
	dir := filepath.Join(cache, digest([]byte(id+dst)))
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(dir, m.Chunks[0])
	if err := os.WriteFile(source, make([]byte, ChunkSize), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := (DownloadOptions{ReuseFile: source}).Download(t.Context(), p, id, dst, cache, nil); err == nil {
		t.Fatal("reuse file inside active cache accepted")
	}
	if _, err := os.Stat(source); err != nil {
		t.Fatal("reuse file removed", err)
	}
	m.Chunks[1] = m.Chunks[0]
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	id = digest(raw)
	p.values[target(index, id)] = raw
	o := DownloadOptions{Window: 2}
	if _, err := o.Download(t.Context(), p, id, dst, cache, func(int, int) { t.Fatal("invalid manifest made progress") }); err == nil {
		t.Fatal("inconsistent lengths accepted")
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("invalid file published")
	}
}

func TestPrefetchCorruption(t *testing.T) {
	data := make([]byte, 2*ChunkSize)
	data[0] = 1
	p, id, m := downloadFixture(t, data)
	p.values[target(chunk, m.Chunks[0])] = data[ChunkSize:]
	cache, dst := t.TempDir(), filepath.Join(t.TempDir(), "out")
	o := DownloadOptions{Window: 2, ReuseFile: testSource(t, make([]byte, len(data)))}
	_, err := o.Download(t.Context(), p, id, dst, cache, func(int, int) { t.Fatal("corrupt block made progress") })
	if err == nil {
		t.Fatal("corrupt download accepted")
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("destination published")
	}
	if _, err := os.Stat(filepath.Join(cache, digest([]byte(id+dst)), m.Chunks[1])); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("second chunk committed out of order")
	}
}
