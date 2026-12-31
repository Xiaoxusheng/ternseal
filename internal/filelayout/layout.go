// Package filelayout 定义客户端、文件服务和离线维护共用的清单格式。
package filelayout

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
)

const (
	ChunkSize         = 1 << 20
	MaxBytes    int64 = 4 << 30
	Root              = "/tern-files/v1/"
	Chunk             = Root + "chunk/"
	Index             = Root + "manifest/"
	maxManifest       = 300 << 10
)

type Manifest struct {
	Version int      `json:"version"`
	Bytes   int64    `json:"bytes"`
	SHA256  string   `json:"sha256"`
	Chunks  []string `json:"chunks"`
}

func Digest(p []byte) string {
	s := sha256.Sum256(p)
	return hex.EncodeToString(s[:])
}

func ValidID(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// 每段最多 63 字节。内部只对已验证的 64 位小写摘要调用。
func Target(kind, id string) string { return kind + id[:32] + "/" + id[32:] }

func Parse(raw []byte) (Manifest, error) {
	var m Manifest
	bad := errors.New("filetransfer: invalid manifest")
	if len(raw) > maxManifest || json.Unmarshal(raw, &m) != nil || m.Version != 1 ||
		m.Bytes < 0 || m.Bytes > MaxBytes || !ValidID(m.SHA256) || m.Chunks == nil ||
		int64(len(m.Chunks)) != (m.Bytes+ChunkSize-1)/ChunkSize {
		return Manifest{}, bad
	}
	for _, h := range m.Chunks {
		if !ValidID(h) {
			return Manifest{}, bad
		}
	}
	canonical, err := json.Marshal(m)
	if err != nil || !bytes.Equal(raw, canonical) {
		return Manifest{}, bad
	}
	return m, nil
}

func (m Manifest) Size(i int) int64 {
	return min(int64(ChunkSize), m.Bytes-int64(i)*ChunkSize)
}
