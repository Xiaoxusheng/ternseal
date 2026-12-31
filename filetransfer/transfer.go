package filetransfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/Xiaoxusheng/ternseal"
	"github.com/Xiaoxusheng/ternseal/wire"
)

// Peer 由已认证的 *tern.Client 实现。所有请求沿用调用方的连接和期限。
type Peer interface {
	Read(context.Context, string) (wire.Message, error)
	RoundTrip(context.Context, wire.Message) (wire.Message, error)
}

// Result.ID 标识内容清单。SHA256 是原文件的摘要。Reused 按块计数。
type Result struct {
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
	Chunks int    `json:"chunks"`
	Reused int    `json:"reused"`
}

// Progress 在每个已确认的分块后同步调用，可以传 nil。
type Progress func(done, total int)

func ready(ctx context.Context, c Peer) error {
	r, err := c.Read(ctx, info)
	if err != nil {
		return err
	}
	if !binaryValue(r) || string(r.Body) != signature {
		return fmt.Errorf("filetransfer: expected serve-files endpoint (got %s)", r.Code)
	}
	return nil
}

// 每次重跑先探测。哈希路径和仅创建的条件保证丢失回包后也不会覆盖其他数据。
// 大文件的原始字节不复制到客户端 Journal，不依赖已经到期的操作号。
func ensure(ctx context.Context, c Peer, kind, id string, b []byte) (bool, error) {
	check, want := target(kind, id), b
	if kind == chunk {
		check, want = target(probe, id), []byte(id)
	}
	verify := func(r wire.Message) error {
		if !binaryValue(r) || !bytes.Equal(r.Body, want) {
			return fmt.Errorf("filetransfer: object mismatch (%s)", r.Code)
		}
		return nil
	}
	r, err := c.Read(ctx, check)
	if err != nil {
		return false, err
	}
	if r.Code != wire.Missing {
		return true, verify(r)
	}
	req, err := tern.NewWrite(wire.Put, target(kind, id), 1, b, make([]byte, 16))
	if err != nil {
		return false, err
	}
	r, err = c.RoundTrip(ctx, req)
	if err != nil {
		return false, err
	}
	switch r.Code {
	case wire.Stored:
		return false, nil
	case wire.Stale:
		// 另一上传者可能已经创建相同内容，复查后才复用。
		r, err = c.Read(ctx, check)
		if err != nil {
			return false, err
		}
		return true, verify(r)
	default:
		return false, fmt.Errorf("filetransfer: PUT returned %s", r.Code)
	}
}

// Upload 顺序读取普通文件，每块完成后才能发布最终清单。失败后重跑可复用已提交的块。
// 上传期间应保持源文件不变，分块目录和清单仅包含内容摘要，不包含本地路径。
func Upload(ctx context.Context, c Peer, path string, progress Progress) (Result, error) {
	var result Result
	fi, err := os.Stat(path)
	if err != nil {
		return result, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > MaxBytes {
		return result, errors.New("filetransfer: expected a regular file up to 4 GiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return result, err
	}
	defer f.Close()
	if opened, e := f.Stat(); e != nil || !os.SameFile(fi, opened) || !opened.Mode().IsRegular() {
		return result, errors.New("filetransfer: source changed before upload")
	}
	if err = ready(ctx, c); err != nil {
		return result, err
	}
	n := int((fi.Size() + ChunkSize - 1) / ChunkSize)
	m := manifest{Version: 1, Bytes: fi.Size(), Chunks: make([]string, 0, n)}
	confirmed := make(map[string]bool, n)
	whole := sha256.New()
	buf := make([]byte, ChunkSize)
	for i := 0; i < n; i++ {
		if err = ctx.Err(); err != nil {
			return result, err
		}
		b := buf[:min(int64(ChunkSize), fi.Size()-int64(i)*ChunkSize)]
		if _, err = io.ReadFull(f, b); err != nil {
			return result, fmt.Errorf("filetransfer: source changed: %w", err)
		}
		whole.Write(b)
		h := digest(b)
		// 内容寻址的分块只允许创建，本次已确认的相同块无需再次发起探测。
		used := confirmed[h]
		if !used {
			used, err = ensure(ctx, c, chunk, h, b)
			if err != nil {
				return result, fmt.Errorf("upload chunk %d: %w", i+1, err)
			}
			confirmed[h] = true
		}
		if used {
			result.Reused++
		}
		m.Chunks = append(m.Chunks, h)
		if progress != nil {
			progress(i+1, n)
		}
	}
	after, err := os.Stat(path)
	if err != nil {
		return result, err
	}
	if !os.SameFile(fi, after) || after.Size() != fi.Size() || !fi.ModTime().Equal(after.ModTime()) {
		return result, errors.New("filetransfer: source changed during upload")
	}
	m.SHA256 = hex.EncodeToString(whole.Sum(nil))
	raw, err := json.Marshal(m)
	if err != nil {
		return result, err
	}
	id := digest(raw)
	if err = ctx.Err(); err != nil {
		return result, err
	}
	if _, err = ensure(ctx, c, index, id, raw); err != nil {
		return result, fmt.Errorf("publish manifest: %w", err)
	}
	return Result{ID: id, SHA256: m.SHA256, Bytes: m.Bytes, Chunks: n, Reused: result.Reused}, nil
}

func object(ctx context.Context, c Peer, kind, id string) ([]byte, error) {
	r, err := c.Read(ctx, target(kind, id))
	if err != nil {
		return nil, err
	}
	if !binaryValue(r) || digest(r.Body) != id {
		return nil, fmt.Errorf("filetransfer: missing or corrupt object (%s)", r.Code)
	}
	return r.Body, nil
}

// Download 在调用方指定的私有缓存目录保留已校验的块。中断后重跑同一 ID 和目标路径即可恢复。
// 目标父目录也必须可信且支持硬链接。校验整文件后原子发布，不覆盖已有路径。
func Download(ctx context.Context, c Peer, id, dst, cache string, progress Progress) (Result, error) {
	return DownloadOptions{}.Download(ctx, c, id, dst, cache, progress)
}

// DownloadOptions 的零值与 Download 相同。
type DownloadOptions struct {
	// Window 是单文件最多同时预读的分块数，0 和 1 表示串行。大于 1 要求 Peer 支持并发读取。
	Window int
	// ReuseFile 是用户指定的本地旧文件。只读相同偏移的内容，不修改或上传此文件。
	ReuseFile string
}

// Download 在同一连接内按指定窗口预读，仍按清单顺序写入缓存和通知进度。
func (o DownloadOptions) Download(ctx context.Context, c Peer, id, dst, cache string, progress Progress) (result Result, err error) {
	if o.Window < 0 || o.Window > 4 {
		return result, errors.New("filetransfer: download window must be 0..4")
	}
	if !validID(id) || cache == "" || dst == "" {
		return result, errors.New("filetransfer: invalid id, destination or cache")
	}
	if _, e := os.Lstat(dst); e == nil {
		return result, os.ErrExist
	} else if !errors.Is(e, os.ErrNotExist) {
		return result, e
	}
	if err = ready(ctx, c); err != nil {
		return result, err
	}
	raw, err := object(ctx, c, index, id)
	if err != nil {
		return result, err
	}
	m, err := parseManifest(raw)
	if err != nil {
		return result, err
	}
	// 多个位置可以共用同一分块，非整块的尾部不能和前面的整块共用摘要。
	if n := len(m.Chunks); m.Bytes%ChunkSize != 0 && slices.Contains(m.Chunks[:n-1], m.Chunks[n-1]) {
		return result, errors.New("filetransfer: inconsistent chunk length")
	}
	absolute, e := filepath.Abs(dst)
	if e != nil {
		return result, e
	}
	// 各目标路径独立缓存，避免并发下载到不同文件时相互清理。目录名不含原始路径。
	dir := filepath.Join(cache, digest([]byte(id+absolute)))
	if err = os.MkdirAll(dir, 0700); err != nil {
		return result, err
	}
	fi, e := os.Lstat(dir)
	if e != nil || !fi.IsDir() {
		return result, errors.New("filetransfer: expected a private cache directory")
	}
	var reuse *os.File
	if o.ReuseFile != "" {
		reuse, err = openReuseFile(o.ReuseFile, fi)
		if err != nil {
			return result, err
		}
		defer reuse.Close()
	}
	// 缓存检查和最终组装均为串行，复用一个缓冲区，多读一个字节检测长度变化。
	scratch := make([]byte, min(m.Bytes, ChunkSize)+1)
	result.Reused, err = m.fetch(ctx, c, dir, scratch, reuse, max(1, o.Window), progress)
	if err != nil {
		return result, err
	}
	if err = publish(ctx, m, dst, dir, scratch); err != nil {
		return result, err
	}
	// 成品已发布。只清理本清单指定的缓存，失败时可由用户清理。
	for _, h := range m.Chunks {
		_ = os.Remove(filepath.Join(dir, h))
	}
	_ = os.Remove(dir)
	return Result{ID: id, SHA256: m.SHA256, Bytes: m.Bytes, Chunks: len(m.Chunks), Reused: result.Reused}, nil
}

func (m manifest) size(i int) int64 {
	return min(int64(ChunkSize), m.Bytes-int64(i)*ChunkSize)
}

// 网络传输期间只写私有缓存。全部收到后才在目标目录组装，复验每块和全文件。
func publish(ctx context.Context, m manifest, dst, dir string, scratch []byte) (err error) {
	if err = ctx.Err(); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".tern-download-*")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.Remove(tmp.Name())) }()
	assemble := func() error {
		whole := sha256.New()
		for i, h := range m.Chunks {
			if e := ctx.Err(); e != nil {
				return e
			}
			b, e := cached(filepath.Join(dir, h), h, m.size(i), scratch)
			if e != nil {
				return e
			}
			if b == nil {
				return errors.New("filetransfer: cache missing or changed")
			}
			if _, e = tmp.Write(b); e != nil {
				return e
			}
			whole.Write(b)
		}
		if hex.EncodeToString(whole.Sum(nil)) != m.SHA256 {
			return errors.New("filetransfer: whole file digest mismatch")
		}
		return tmp.Sync()
	}
	if err = errors.Join(assemble(), tmp.Close()); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return os.Link(tmp.Name(), dst)
}

func cached(path, h string, size int64, scratch []byte) ([]byte, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("filetransfer: unsafe cache entry")
	}
	if fi.Size() != size {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	n, err := io.ReadFull(f, scratch[:size+1])
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return nil, err
	}
	b := scratch[:n]
	if int64(n) != size || digest(b) != h {
		return nil, nil
	}
	return b, nil
}

func openReuseFile(path string, cacheDir os.FileInfo) (*os.File, error) {
	// 成功后会清理本次缓存，不能将里面的文件同时作为用户的旧文件。
	parent, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	if os.SameFile(parent, cacheDir) {
		return nil, errors.New("filetransfer: reuse file inside active download cache")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("filetransfer: expected a regular reuse file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if opened, e := f.Stat(); e != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		f.Close()
		return nil, errors.New("filetransfer: reuse file changed before opening")
	}
	return f, nil
}

// 按相同偏移尝试本地复用，文件较短或摘要不匹配时回退到远端。
func reuseBlock(f *os.File, i int, h string, b []byte) (bool, error) {
	if f == nil {
		return false, nil
	}
	n, err := f.ReadAt(b, int64(i)*ChunkSize)
	if err != nil && err != io.EOF {
		return false, err
	}
	return n == len(b) && digest(b) == h, nil
}

// 只预读窗口内缺失的唯一块。读操作可乱序完成，落缓存和进度始终按清单顺序。
// 每个结果独占一个带缓冲的通道，提前返回时取消并等待所有读取退出。
func (m manifest) fetch(ctx context.Context, c Peer, dir string, scratch []byte, reuse *os.File, window int, progress Progress) (int, error) {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()

	type block struct {
		local bool
		data  []byte
		err   error
	}
	pending := make(map[string]chan block, window)
	reused, next := 0, 0
	for i, h := range m.Chunks {
		if err := ctx.Err(); err != nil {
			return reused, err
		}
		for next < len(m.Chunks) && next < i+window {
			j := next
			next++
			key := m.Chunks[j]
			if pending[key] != nil {
				continue
			}
			b, err := cached(filepath.Join(dir, key), key, m.size(j), scratch)
			if err != nil {
				return reused, fmt.Errorf("download chunk %d: %w", j+1, err)
			}
			if b != nil {
				continue
			}
			part := scratch[:m.size(j)]
			local, err := reuseBlock(reuse, j, key, part)
			if err != nil {
				return reused, fmt.Errorf("reuse chunk %d: %w", j+1, err)
			}
			ch := make(chan block, 1)
			pending[key] = ch
			if local {
				// 窗口内的后续预读会复用 scratch，串行时无需拷贝。
				if window > 1 {
					part = bytes.Clone(part)
				}
				ch <- block{local: true, data: part}
				continue
			}
			read := func() {
				data, e := object(ctx, c, chunk, key)
				ch <- block{data: data, err: e}
			}
			if window == 1 {
				read()
			} else {
				wg.Go(read)
			}
		}

		if ch := pending[h]; ch != nil {
			r := <-ch
			delete(pending, h)
			if r.err != nil {
				return reused, fmt.Errorf("download chunk %d: %w", i+1, r.err)
			}
			if err := ctx.Err(); err != nil {
				return reused, err
			}
			if int64(len(r.data)) != m.size(i) {
				return reused, fmt.Errorf("download chunk %d: chunk length mismatch", i+1)
			}
			if err := saveChunk(dir, h, r.data); err != nil {
				return reused, fmt.Errorf("download chunk %d: %w", i+1, err)
			}
			if r.local {
				reused++
			}
		} else {
			reused++
		}
		if progress != nil {
			progress(i+1, len(m.Chunks))
		}
	}
	return reused, nil
}

// 损坏的块重新读取，以同目录临时文件替换。重启后仍需校验大小和摘要。
func saveChunk(dir, h string, b []byte) error {
	tmp, err := os.CreateTemp(dir, ".receive-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, h))
}
