// Package filetransfer 使用 Tern/1 的 READ 和仅创建 PUT 传输文件。
// 只在明确启用此应用的服务上使用。文件 ID 是清单摘要，不包含本机路径。
package filetransfer

import (
	"bytes"
	"crypto/sha256"
	"strings"

	"github.com/Xiaoxusheng/ternseal/internal/filelayout"
	"github.com/Xiaoxusheng/ternseal/wire"
)

const (
	ChunkSize = filelayout.ChunkSize
	MaxBytes  = filelayout.MaxBytes
	root      = filelayout.Root
	info      = root + "info"
	chunk     = filelayout.Chunk
	probe     = root + "probe/"
	index     = filelayout.Index
	signature = "tern-files-v1"
)

type manifest filelayout.Manifest

func digest(p []byte) string        { return filelayout.Digest(p) }
func validID(s string) bool         { return filelayout.ValidID(s) }
func target(kind, id string) string { return filelayout.Target(kind, id) }
func parseManifest(raw []byte) (manifest, error) {
	m, err := filelayout.Parse(raw)
	return manifest(m), err
}

func (m manifest) size(i int) int64 { return filelayout.Manifest(m).Size(i) }

// Handle 仅在专用的文件服务上使用。req 已由 Tern 解码校验并完成身份映射。
// next 仍须执行存储层授权和事务处理。探测与实际读取使用同一资源的读取权限。
func Handle(req wire.Message, next func(wire.Message) wire.Message) wire.Message {
	deny := wire.Message{Code: wire.Denied}
	t := string(req.Fields[wire.Target])
	if req.Code == wire.Read && t == info {
		// 在返回静态应用标识前也要执行读权限检查。
		r := next(req)
		if r.Code != wire.Missing && r.Code != wire.Value {
			return r
		}
		v := sha256.Sum256([]byte(signature))
		return wire.Message{Code: wire.Value, Fields: map[byte][]byte{wire.Format: {1}, wire.Version: v[:16]}, Body: []byte(signature)}
	}
	kind := chunk
	if strings.HasPrefix(t, index) {
		kind = index
	}
	if strings.HasPrefix(t, probe) {
		kind = probe
	}
	path, ok := strings.CutPrefix(t, kind)
	if !ok || len(path) != 65 || path[32] != '/' {
		return deny
	}
	id := path[:32] + path[33:]
	if !validID(id) {
		return deny
	}
	if kind == probe {
		if req.Code != wire.Read {
			return deny
		}
		r := next(wire.Message{Code: wire.Read, Fields: map[byte][]byte{wire.Target: []byte(target(chunk, id))}})
		if r.Code == wire.Value {
			if !binaryValue(r) || digest(r.Body) != id {
				return wire.Message{Code: wire.Unavailable}
			}
			r.Body = []byte(id)
		}
		return r
	}
	switch req.Code {
	case wire.Read, wire.Check, wire.Seal:
		return next(req)
	case wire.Put:
		if !bytes.Equal(req.Fields[wire.Match], make([]byte, 16)) || !bytes.Equal(req.Fields[wire.Format], []byte{1}) ||
			len(req.Body) == 0 || digest(req.Body) != id {
			return deny
		}
		if kind == index {
			if _, err := parseManifest(req.Body); err != nil {
				return deny
			}
		}
		return next(req)
	default:
		return deny
	}
}

func binaryValue(r wire.Message) bool {
	return r.Code == wire.Value && bytes.Equal(r.Fields[wire.Format], []byte{1})
}
