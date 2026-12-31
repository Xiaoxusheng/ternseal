package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"strings"

	"github.com/Xiaoxusheng/ternseal/internal/filelayout"
	"github.com/Xiaoxusheng/ternseal/wire"
	bolt "go.etcd.io/bbolt"
)

// CLI 文件服务的两个专用租户。普通资源即使采用同一路径也不受文件维护影响。
func fileNamespace(service, tenant string) bool {
	if tenant == "files-demo" {
		return service == "local-tern-demo"
	}
	fp, ok := strings.CutPrefix(service, "ternseal-lan-")
	return tenant == "files-paired" && ok && filelayout.ValidID(fp)
}

func fileTenant(tx *bolt.Tx, tenant string) bool {
	if tenant != "files-paired" && tenant != "files-demo" {
		return false
	}
	return fileNamespace(string(tx.Bucket(meta).Get(serviceKey)), tenant)
}

type fileQuota struct {
	limit, used, sequence uint64
}

func quotaKey(tenant string) []byte { return []byte("files/quota/" + tenant) }

// 将键、24 字节记录一同校验，避免偶发损坏使配额或回收期限失效。
// 此摘要不能抵御可以同时重写记录与摘要的本地管理员。
func sealFileRecord(key, data []byte) []byte {
	h := sha256.New()
	h.Write(key)
	h.Write(data)
	return h.Sum(data)
}

func validFileRecord(key, data []byte) bool {
	return len(data) == 24+sha256.Size && bytes.Equal(sealFileRecord(key, data[:24:24]), data)
}

func loadQuota(tx *bolt.Tx, tenant string) (fileQuota, error) {
	b := tx.Bucket(meta).Get(quotaKey(tenant))
	if b == nil {
		return fileQuota{}, nil
	}
	if !validFileRecord(quotaKey(tenant), b) {
		return fileQuota{}, errHistory
	}
	q := fileQuota{binary.BigEndian.Uint64(b), binary.BigEndian.Uint64(b[8:]), binary.BigEndian.Uint64(b[16:])}
	if q.limit == 0 || q.limit > 1<<40 || q.sequence > tx.Bucket(resources).Sequence() {
		return fileQuota{}, errHistory
	}
	return q, nil
}

func (q fileQuota) save(tx *bolt.Tx, tenant string) error {
	m := tx.Bucket(meta)
	if q.limit == 0 {
		return m.Delete(quotaKey(tenant))
	}
	data := binary.BigEndian.AppendUint64(nil, q.limit)
	data = binary.BigEndian.AppendUint64(data, q.used)
	data = binary.BigEndian.AppendUint64(data, tx.Bucket(resources).Sequence())
	key := quotaKey(tenant)
	return m.Put(key, sealFileRecord(key, data))
}

func fileValues(tx *bolt.Tx, id Identity, visit func(string, wire.Message) error) error {
	prefix := resourceKey(id, nil)
	c := tx.Bucket(resources).Cursor()
	for k, v := c.Seek(prefix); bytes.HasPrefix(k, prefix); k, v = c.Next() {
		value, err := wire.Decode(v)
		if err != nil || value.Code != wire.Value || !bytes.Equal(value.Fields[wire.Format], []byte{1}) || len(value.Body) == 0 {
			return errHistory
		}
		if err := visit(string(k[len(prefix):]), value); err != nil {
			return err
		}
	}
	return nil
}

// 仅创建的分块和清单按实际存储的正文计费，在同一写事务内检查和更新。
// 资源序号变化但配额记录未更新时（如切换到普通服务后再切回）重新计数。
func (q *fileQuota) fits(tx *bolt.Tx, id Identity, size uint64) (bool, error) {
	if q.limit == 0 {
		return true, nil
	}
	if q.sequence != tx.Bucket(resources).Sequence() {
		q.used = 0
		if err := fileValues(tx, id, func(_ string, v wire.Message) error {
			q.used += uint64(len(v.Body))
			return nil
		}); err != nil {
			return false, err
		}
	}
	return q.used <= q.limit && size <= q.limit-q.used, nil
}

// 离线回收后上传端可能仍持有旧的探测结果。提交清单前必须在写事务内
// 确认引用全部存在且长度正确，禁止发布无法下载的清单。
func validFilePut(tx *bolt.Tx, id Identity, req wire.Message) bool {
	if req.Code != wire.Put || !bytes.Equal(req.Fields[wire.Match], make([]byte, 16)) || !bytes.Equal(req.Fields[wire.Format], []byte{1}) || len(req.Body) == 0 {
		return false
	}
	path := string(req.Fields[wire.Target])
	h := filelayout.Digest(req.Body)
	if path == filelayout.Target(filelayout.Chunk, h) {
		return true
	}
	if path != filelayout.Target(filelayout.Index, h) {
		return false
	}
	m, err := filelayout.Parse(req.Body)
	if err != nil {
		return false
	}
	table := tx.Bucket(resources)
	for i, hash := range m.Chunks {
		key := resourceKey(id, []byte(filelayout.Target(filelayout.Chunk, hash)))
		v, e := wire.Decode(table.Get(key))
		if e != nil || v.Code != wire.Value || !bytes.Equal(v.Fields[wire.Format], []byte{1}) || int64(len(v.Body)) != m.Size(i) {
			return false
		}
	}
	return true
}
