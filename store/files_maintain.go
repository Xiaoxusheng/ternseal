package store

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"time"

	"github.com/Xiaoxusheng/ternseal/internal/filelayout"
	"github.com/Xiaoxusheng/ternseal/wire"
	bolt "go.etcd.io/bbolt"
)

// FileMaintenance 零值只读。Collect 和 QuotaBytes 互斥，显式指定配额为零表示解除限制。
type FileMaintenance struct {
	Collect    bool
	QuotaBytes *uint64
}

// FileReport 报告扫描时的对象数和可回收情况，UsedBytes、QuotaBytes 为操作后数值。
// 计费仅统计去重后分块与清单的正文，不包含回执、元数据或文件系统空闲页。
type FileReport struct {
	Chunks       int    `json:"chunks"`
	Manifests    int    `json:"manifests"`
	Orphans      int    `json:"orphans"`
	Eligible     int    `json:"eligible"`
	Removed      int    `json:"removed"`
	UsedBytes    uint64 `json:"used_bytes"`
	QuotaBytes   uint64 `json:"quota_bytes"`
	OrphanBytes  uint64 `json:"orphan_bytes"`
	RemovedBytes uint64 `json:"removed_bytes"`
}

// MaintainFiles 离线维护 CLI 文件库。仅在明确请求时打开写权限。
// 删除后 bbolt 可复用空闲页，数据库文件不会立即缩小。
func MaintainFiles(path, service, tenant string, opts FileMaintenance) (FileReport, error) {
	return maintainFiles(path, service, tenant, opts, time.Time{})
}

func maintainFiles(path, service, tenant string, opts FileMaintenance, now time.Time) (FileReport, error) {
	if !fileNamespace(service, tenant) || opts.QuotaBytes != nil && (opts.Collect || *opts.QuotaBytes > 1<<40) {
		return FileReport{}, errors.New("tern: invalid file maintenance options")
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return FileReport{}, err
	}
	if !fi.Mode().IsRegular() || fi.Size() == 0 {
		return FileReport{}, errors.New("tern: expected an existing file server database")
	}

	readonly := !opts.Collect && opts.QuotaBytes == nil
	db, err := bolt.Open(path, 0600, &bolt.Options{ReadOnly: readonly, Timeout: time.Second})
	if err != nil {
		return FileReport{}, err
	}
	var report FileReport
	err = db.View(func(tx *bolt.Tx) error {
		m := tx.Bucket(meta)
		if m == nil || (!readonly && m.Get(mirrorKey) != nil) || !bytes.Equal(m.Get(serviceKey), []byte(service)) ||
			tx.Bucket(resources) == nil || tx.Bucket(receipts) == nil || tx.Bucket(jobs) == nil {
			return errHistory
		}
		var failed bool
		for range tx.Check() {
			failed = true
		}
		if failed {
			return errHistory
		}
		return nil
	})
	if err == nil {
		run := db.View
		if !readonly {
			run = db.Update
		}
		if now.IsZero() {
			now = time.Now()
		}
		err = run(func(tx *bolt.Tx) error {
			m := tx.Bucket(meta)
			if now.UnixMilli() < 0 || uint64(now.UnixMilli()) < m.Sequence() {
				return errClockRollback
			}
			at := uint64(now.UnixMilli())
			quota, e := loadQuota(tx, tenant)
			if e != nil {
				return e
			}
			if opts.QuotaBytes != nil {
				quota.limit = *opts.QuotaBytes
			}
			report.QuotaBytes = quota.limit
			if e = report.scan(tx, Identity{Tenant: tenant}, at, opts.Collect); e != nil {
				return e
			}
			if readonly {
				return nil
			}
			if e = m.SetSequence(at); e != nil {
				return e
			}
			quota.used = report.UsedBytes
			return quota.save(tx, tenant)
		})
	}
	if err = errors.Join(err, db.Close()); err != nil {
		return FileReport{}, err
	}
	return report, nil
}

// 首次标记发生在分块提交之后，25 小时覆盖 24 小时回执窗口及允许的 30 秒超前。
// 只清理第二次完整扫描仍无引用且资源版本一致的分块，不删除任何回执。
const orphanGraceMS = uint64(25 * time.Hour / time.Millisecond)

type chunkRecord struct {
	size       int64
	version    [16]byte
	referenced bool
}

func (r *FileReport) scan(tx *bolt.Tx, id Identity, at uint64, collect bool) error {
	chunks := make(map[string]*chunkRecord)
	table := tx.Bucket(resources)
	// 同一租户内按路径升序遍历，chunk/ 先于 manifest/。只保留定长索引。
	err := fileValues(tx, id, func(path string, v wire.Message) error {
		r.UsedBytes += uint64(len(v.Body))
		h := filelayout.Digest(v.Body)
		switch path {
		case filelayout.Target(filelayout.Chunk, h):
			version := v.Fields[wire.Version]
			if len(version) != 16 || binary.BigEndian.Uint64(version) != 0 ||
				binary.BigEndian.Uint64(version[8:]) == 0 || binary.BigEndian.Uint64(version[8:]) > table.Sequence() {
				return errHistory
			}
			chunks[h] = &chunkRecord{size: int64(len(v.Body)), version: [16]byte(version)}
			r.Chunks++
		case filelayout.Target(filelayout.Index, h):
			m, e := filelayout.Parse(v.Body)
			if e != nil {
				return errHistory
			}
			for i, key := range m.Chunks {
				entry := chunks[key]
				if entry == nil || entry.size != m.Size(i) {
					return errHistory
				}
				entry.referenced = true
			}
			r.Manifests++
		default:
			return errHistory
		}
		return nil
	})
	if err != nil {
		return err
	}

	marks := tx.Bucket(meta)
	for h, entry := range chunks {
		key := []byte("files/gc/" + id.Tenant + "/" + h)
		mark := marks.Get(key)
		if mark != nil && (!validFileRecord(key, mark) || binary.BigEndian.Uint64(mark) > marks.Sequence()) {
			return errHistory
		}
		if entry.referenced {
			if collect && mark != nil {
				if err := marks.Delete(key); err != nil {
					return err
				}
			}
			continue
		}
		r.Orphans++
		r.OrphanBytes += uint64(entry.size)
		if mark == nil || !bytes.Equal(mark[8:24], entry.version[:]) {
			if collect {
				data := binary.BigEndian.AppendUint64(nil, at)
				if err := marks.Put(key, sealFileRecord(key, append(data, entry.version[:]...))); err != nil {
					return err
				}
			}
			continue
		}
		if at-binary.BigEndian.Uint64(mark) < orphanGraceMS {
			continue
		}
		r.Eligible++
		if !collect {
			continue
		}
		path := filelayout.Target(filelayout.Chunk, h)
		if err := table.Delete(resourceKey(id, []byte(path))); err != nil {
			return err
		}
		if err := marks.Delete(key); err != nil {
			return err
		}
		r.Removed++
		r.RemovedBytes += uint64(entry.size)
		r.UsedBytes -= uint64(entry.size)
	}
	return nil
}
