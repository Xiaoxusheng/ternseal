package store

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
	bolt "go.etcd.io/bbolt"
)

// 小库全量同步。外部卷的独占挂载、旧主隔离与防回滚由部署层保证。
// 业务库是暂存副本，镜像事务成功才可对外发布本组结果。
const mirrorMaxBytes = 64 << 20

// MirrorWatermark 限制小库镜像的新写入准入，给整组提交和恢复留出空间。
const MirrorWatermark = 16 << 20

var (
	mirrorKey = []byte("sync-mirror-v1")
	imageKey  = []byte("image")
	recordKey = []byte("record")
)

type mirrorGuard struct {
	mu     sync.RWMutex
	failed bool
	db     *bolt.DB
	file   os.FileInfo
}

// 由 bbolt 打开并锁定同一个新文件或已存在文件。恢复时绝不创建空镜像。
func openMirror(path string, create bool) (*mirrorGuard, error) {
	g := new(mirrorGuard)
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second, OpenFile: func(p string, flags int, mode os.FileMode) (*os.File, error) {
		if create {
			flags |= os.O_EXCL | os.O_CREATE
		} else {
			flags &^= os.O_CREATE
		}
		f, err := os.OpenFile(p, flags, mode)
		if err != nil {
			return nil, err
		}
		g.file, err = f.Stat()
		if err != nil || !g.file.Mode().IsRegular() || (!create && g.file.Size() == 0) {
			_ = f.Close()
			return nil, errors.Join(errHistory, err)
		}
		return f, nil
	}})
	if err != nil {
		return nil, fmt.Errorf("tern: open mirror: %w", err)
	}
	g.db = db
	return g, nil
}

func (g *mirrorGuard) available() bool {
	if g.failed {
		return false
	}
	fi, err := os.Stat(g.db.Path())
	return err == nil && os.SameFile(fi, g.file)
}

func checkPages(tx *bolt.Tx) error {
	var first error
	for err := range tx.Check() {
		if first == nil {
			first = err
		}
	}
	return first
}

// 普通请求与文件服务可复用同一路径。禁止将已有文件状态的库锁入普通请求模式。
func rejectFileHistory(tx *bolt.Tx, service string) error {
	for _, tenant := range []string{"files-paired", "files-demo"} {
		if !fileNamespace(service, tenant) {
			continue
		}
		prefix := resourceKey(Identity{Tenant: tenant}, nil)
		k, _ := tx.Bucket(resources).Cursor().Seek(prefix)
		if bytes.HasPrefix(k, prefix) || tx.Bucket(meta).Get(quotaKey(tenant)) != nil {
			return errors.New("tern: file store cannot use request mirror")
		}
		return tx.Bucket(receipts).ForEach(func(key, _ []byte) error {
			if len(key) < 24 || bytes.HasPrefix(key[24:], prefix) {
				return errHistory
			}
			return nil
		})
	}
	return nil
}

// EnableMirror 离线绑定已有库和全新镜像。启用前先停写并保留可信备份。
// 若初始化中断，不允许直接从未验证的业务库生成新历史。
func EnableMirror(path, mirrorPath, service string) (err error) {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() || fi.Size() == 0 || mirrorPath == "" {
		return errHistory
	}
	s, err := Open(path, Options{Service: service})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	if err = s.db.View(func(tx *bolt.Tx) error {
		if tx.Size() >= MirrorWatermark {
			return errors.New("tern: initial store must be smaller than 16 MiB for mirror mode")
		}
		if err := rejectFileHistory(tx, service); err != nil {
			return err
		}
		return checkPages(tx)
	}); err != nil {
		return err
	}
	g, err := openMirror(mirrorPath, true)
	if err != nil {
		return err
	}
	s.mirror = g
	var id [16]byte
	if _, err = rand.Read(id[:]); err != nil {
		return err
	}
	if err = s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(meta).Put(mirrorKey, id[:]) }); err != nil {
		return err
	}
	// 激活完成后，主库任一元页回退也不得绕过镜像绑定。
	if err = s.db.Update(func(*bolt.Tx) error { return nil }); err != nil {
		return err
	}
	if err = s.publishMirror(0); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, err := os.Open(filepath.Dir(mirrorPath))
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

// 镜像发布时观察到的时钟可能比本地事务更新。将这个水位和权威快照一起校验。
type mirrorRecord struct {
	SnapshotRecord
	Floor uint64
}

func (r mirrorRecord) save(b *bolt.Bucket) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	h := sha256.Sum256(raw)
	return b.Put(recordKey, append(raw, h[:]...))
}

func loadMirror(b *bolt.Bucket, service string) (mirrorRecord, []byte, error) {
	var r mirrorRecord
	if b == nil {
		return r, nil, errHistory
	}
	raw := b.Get(recordKey)
	n := len(raw) - sha256.Size
	if n <= 0 {
		return r, nil, errHistory
	}
	h := sha256.Sum256(raw[:n])
	data := b.Get(imageKey)
	if !bytes.Equal(h[:], raw[n:]) || json.Unmarshal(raw[:n], &r) != nil || service == "" || r.Service != service ||
		r.TxID < 1 || r.Bytes <= 0 || r.Bytes > mirrorMaxBytes || int64(len(data)) != r.Bytes || sha256.Sum256(data) != r.SHA256 {
		return r, nil, fmt.Errorf("%w: invalid mirror record", errHistory)
	}
	return r, data, nil
}

func (g *mirrorGuard) read(service string, use func(mirrorRecord, []byte) error) error {
	return g.db.View(func(tx *bolt.Tx) error {
		if err := checkPages(tx); err != nil {
			return err
		}
		r, data, err := loadMirror(tx.Bucket(mirrorKey), service)
		if err != nil {
			return err
		}
		return use(r, data)
	})
}

// RestoreMirror 在旧写入端已隔离后，从权威镜像恢复到新路径，不覆盖原库。
func RestoreMirror(mirrorPath, newPath, service string) (err error) {
	g, err := openMirror(mirrorPath, false)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, g.db.Close()) }()
	return g.read(service, func(r mirrorRecord, data []byte) error {
		return publishSnapshot(newPath, func(f *os.File) error {
			_, err := f.Write(data)
			return err
		}, func(p string) error { return verifySnapshot(p, r.SnapshotRecord, true) })
	})
}

func (s *Store) attachMirror() error {
	if s.opts.MirrorPath == "" {
		return nil
	}
	g, err := openMirror(s.opts.MirrorPath, false)
	if err != nil {
		return err
	}
	s.mirror = g
	return g.read(s.opts.Service, func(r mirrorRecord, _ []byte) error {
		return s.db.View(func(tx *bolt.Tx) error {
			m := tx.Bucket(meta)
			if tx.ID() != r.TxID || tx.Size() != r.Bytes || m == nil || len(m.Get(mirrorKey)) != 16 || r.Floor < m.Sequence() {
				return errHistory
			}
			s.floor = r.Floor
			h := sha256.New()
			if n, err := tx.WriteTo(h); err != nil || n != r.Bytes || !bytes.Equal(h.Sum(nil), r.SHA256[:]) {
				return errors.Join(errHistory, err)
			}
			return checkPages(tx)
		})
	})
}

func (s *Store) publishMirror(expiry uint64) error {
	g := s.mirror
	if !g.available() {
		return errHistory
	}
	return s.db.View(func(tx *bolt.Tx) error {
		if tx.Size() > mirrorMaxBytes {
			return errors.New("tern: mirror image exceeds 64 MiB")
		}
		var buf bytes.Buffer
		buf.Grow(int(tx.Size()))
		n, err := tx.WriteTo(&buf)
		if err != nil {
			return err
		}
		if n != tx.Size() {
			return io.ErrShortWrite
		}
		record := SnapshotRecord{Service: s.opts.Service, TxID: tx.ID(), Bytes: n, SHA256: sha256.Sum256(buf.Bytes())}
		s.floor = max(s.floor, tx.Bucket(meta).Sequence())
		var windowErr error
		err = g.db.Update(func(dst *bolt.Tx) error {
			b, err := dst.CreateBucketIfNotExists(mirrorKey)
			if err != nil {
				return err
			}
			if expiry != 0 {
				now := s.opts.Now().UnixMilli()
				if now < 0 || uint64(now) < s.floor {
					windowErr = errClockRollback
				} else {
					s.floor = uint64(now)
					if s.floor >= expiry {
						windowErr = errExpired
					}
				}
			}
			if windowErr != nil {
				// 跨期或回拨时只前移旧快照的水位，禁止发布本地暂存的业务结果。
				prev, _, err := loadMirror(b, s.opts.Service)
				if err != nil {
					return err
				}
				prev.Floor = max(prev.Floor, s.floor)
				return prev.save(b)
			}
			if err = b.Put(imageKey, buf.Bytes()); err != nil {
				return err
			}
			return (mirrorRecord{SnapshotRecord: record, Floor: s.floor}).save(b)
		})
		if err != nil {
			return err
		}
		// 返回终态前，让两份 bbolt 元页均指向本轮镜像，避免单页失效回退到旧回执。
		return errors.Join(windowErr, g.db.Update(func(*bolt.Tx) error { return nil }))
	})
}

func (s *Store) commit(group []*writeRequest) {
	g := s.mirror
	if g == nil {
		s.commitLocal(group)
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	// 包括回执命中、时钟水位和回滚后的补写，均须先同步再解锁。
	published := false
	defer func() {
		if !published {
			g.failed = true
			for _, op := range group {
				op.response = status(wire.Unavailable)
			}
		}
	}()
	if !g.available() {
		return
	}
	expiry, safe := s.commitLocal(group)
	published = safe && s.publishMirror(expiry) == nil && g.available()
}
