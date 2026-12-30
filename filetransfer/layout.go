// Package filetransfer 使用 Tern/1 的 READ 和仅创建 PUT 传输文件。
// 只在明确启用此应用的服务上使用。文件 ID 是清单摘要，不包含本机路径。
package filetransfer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/Xiaoxusheng/ternseal/wire"
)

const (
	ChunkSize         = 1 << 20
	MaxBytes    int64 = 4 << 30
	root              = "/tern-files/v1/"
	info              = root + "info"
	chunk             = root + "chunk/"
	probe             = root + "probe/"
	index             = root + "manifest/"
	signature         = "tern-files-v1"
	maxManifest       = 300 << 10
)

type manifest struct {
	Version int      `json:"version"`
	Bytes   int64    `json:"bytes"`
	SHA256  string   `json:"sha256"`
	Chunks  []string `json:"chunks"`
}

func digest(p []byte) string {
	s := sha256.Sum256(p)
	return hex.EncodeToString(s[:])
}

func validID(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// 每段最多 63 字节。内部只对已验证的 64 位小写摘要调用。
func target(kind, id string) string { return kind + id[:32] + "/" + id[32:] }

func parseManifest(raw []byte) (manifest, error) {
	var m manifest
	bad := errors.New("filetransfer: invalid manifest")
	if len(raw) > maxManifest || json.Unmarshal(raw, &m) != nil || m.Version != 1 ||
		m.Bytes < 0 || m.Bytes > MaxBytes || !validID(m.SHA256) || m.Chunks == nil ||
		int64(len(m.Chunks)) != (m.Bytes+ChunkSize-1)/ChunkSize {
		return manifest{}, bad
	}
	for _, h := range m.Chunks {
		if !validID(h) {
			return manifest{}, bad
		}
	}
	canonical, err := json.Marshal(m)
	if err != nil || !bytes.Equal(raw, canonical) {
		return manifest{}, bad
	}
	return m, nil
}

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
