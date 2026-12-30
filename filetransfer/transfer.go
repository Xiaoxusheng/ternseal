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
		used, err := ensure(ctx, c, chunk, h, b)
		if err != nil {
			return result, fmt.Errorf("upload chunk %d: %w", i+1, err)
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
func Download(ctx context.Context, c Peer, id, dst, cache string, progress Progress) (result Result, err error) {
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
	absolute, e := filepath.Abs(dst)
	if e != nil {
		return result, e
	}
	// 各目标路径独立缓存，避免并发下载到不同文件时相互清理。目录名不含原始路径。
	dir := filepath.Join(cache, digest([]byte(id+absolute)))
	if err = os.MkdirAll(dir, 0700); err != nil {
		return result, err
	}
	if fi, e := os.Lstat(dir); e != nil || !fi.IsDir() {
		return result, errors.New("filetransfer: expected a private cache directory")
	}
	for i, h := range m.Chunks {
		if e := ctx.Err(); e != nil {
			return result, e
		}
		used, e := receive(ctx, c, dir, h, m.size(i))
		if e != nil {
			return result, fmt.Errorf("download chunk %d: %w", i+1, e)
		}
		if used {
			result.Reused++
		}
		if progress != nil {
			progress(i+1, len(m.Chunks))
		}
	}
	if err = publish(ctx, m, dst, dir); err != nil {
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
func publish(ctx context.Context, m manifest, dst, dir string) (err error) {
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
			b, e := cached(filepath.Join(dir, h), h, m.size(i))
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

func cached(path, h string, size int64) ([]byte, error) {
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
	b, err := io.ReadAll(io.LimitReader(f, size+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) != size || digest(b) != h {
		return nil, nil
	}
	return b, nil
}

// 损坏的块重新读取，以同目录临时文件替换。重启后仍需校验大小和摘要。
func receive(ctx context.Context, c Peer, dir, h string, size int64) (bool, error) {
	path := filepath.Join(dir, h)
	if b, err := cached(path, h, size); err != nil || b != nil {
		return b != nil, err
	}
	b, err := object(ctx, c, chunk, h)
	if err != nil {
		return false, err
	}
	if int64(len(b)) != size {
		return false, errors.New("filetransfer: chunk length mismatch")
	}
	tmp, err := os.CreateTemp(dir, ".receive-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err = errors.Join(err, tmp.Close()); err != nil {
		return false, err
	}
	return false, os.Rename(tmp.Name(), path)
}
