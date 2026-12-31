package store

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	bolt "go.etcd.io/bbolt"
)

// SnapshotRecord 描述某次一致性快照，必须在数据库之外可信保存。
// 它不能证明备份后没有新的提交，也不能防止快照与记录一起被回滚。
type SnapshotRecord struct {
	Service string
	TxID    int
	Bytes   int64
	SHA256  [sha256.Size]byte
}

// Backup 在同一个只读事务中复制业务、回执、计数器和时间水位。
// 目标必须是私有目录中的新文件。长时间复制可能阻塞数据库扩容。
func (s *Store) Backup(path string) (SnapshotRecord, error) {
	var record SnapshotRecord
	if g := s.mirror; g != nil {
		g.mu.RLock()
		defer g.mu.RUnlock()
		if !g.available() {
			return record, errHistory
		}
	}
	err := publishSnapshot(path, func(f *os.File) error {
		h := sha256.New()
		return s.db.View(func(tx *bolt.Tx) error {
			n, err := tx.WriteTo(io.MultiWriter(f, h))
			if err != nil {
				return err
			}
			if n != tx.Size() {
				return io.ErrShortWrite
			}
			record = SnapshotRecord{Service: s.opts.Service, TxID: tx.ID(), Bytes: n}
			copy(record.SHA256[:], h.Sum(nil))
			return nil
		})
	}, nil)
	if err != nil {
		return SnapshotRecord{}, err
	}
	return record, nil
}

// RestoreSnapshot 只把与可信记录匹配的快照恢复到新路径，不启动服务。
// 必须先隔离原写入端并核对库外进度。如有未覆盖写入，应先对账，禁止开写。
func RestoreSnapshot(src, dst string, latest SnapshotRecord) error {
	if latest.Service == "" || latest.TxID <= 0 || latest.Bytes <= 0 {
		return fmt.Errorf("%w: incomplete snapshot record", errHistory)
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	fi, err := in.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() || fi.Size() != latest.Bytes {
		return fmt.Errorf("%w: unexpected snapshot file", errHistory)
	}
	return publishSnapshot(dst, func(f *os.File) error {
		h := sha256.New()
		if _, err := io.CopyN(io.MultiWriter(f, h), in, latest.Bytes); err != nil {
			return err
		}
		if !bytes.Equal(h.Sum(nil), latest.SHA256[:]) {
			return fmt.Errorf("%w: snapshot digest mismatch", errHistory)
		}
		return nil
	}, func(path string) error { return verifySnapshot(path, latest, false) })
}

func verifySnapshot(path string, latest SnapshotRecord, mirrored bool) error {
	db, err := bolt.Open(path, 0600, &bolt.Options{ReadOnly: true, Timeout: time.Second})
	if err != nil {
		return err
	}
	check := db.View(func(tx *bolt.Tx) error {
		m := tx.Bucket(meta)
		if tx.ID() != latest.TxID || tx.Size() != latest.Bytes || m == nil || (mirrored && len(m.Get(mirrorKey)) != 16) ||
			!bytes.Equal(m.Get(serviceKey), []byte(latest.Service)) ||
			tx.Bucket(resources) == nil || tx.Bucket(jobs) == nil || tx.Bucket(receipts) == nil {
			return fmt.Errorf("%w: snapshot metadata mismatch", errHistory)
		}
		return checkPages(tx)
	})
	return errors.Join(check, db.Close())
}

// 在目标目录内暂存。通过硬链接发布完整文件，避免覆盖已存在的业务库。
// 不支持硬链接时直接失败。目录同步失败时目标可能已存在，调用方应停写检查。
func publishSnapshot(dst string, write func(*os.File) error, verify func(string) error) (err error) {
	dir := filepath.Dir(dst)
	f, err := os.CreateTemp(dir, ".tern-snapshot-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer func() { err = errors.Join(err, os.Remove(name)) }()
	err = write(f)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if verify != nil {
		if err = verify(name); err != nil {
			return err
		}
	}
	if err = os.Link(name, dst); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
