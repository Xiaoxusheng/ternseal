package live

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
)

const (
	defaultRetention = 256
	maxRetention     = 1024
	maxHistoryTopics = 64
)

var (
	historyMeta    = []byte("tern-live/history-v1")
	historyTopics  = []byte("topics")
	historyService = []byte("service")
	historySeed    = []byte("seed")
	errBadHistory  = errors.New("live: incompatible or incomplete event history")
)

// History 是单个共享组的持久消息窗口。通过 OpenHistory 创建，可供多个连接并发使用。
// 零值视为已关闭。调用方负责分组和鉴权，视频不写入这个库。
type History struct {
	mu       sync.RWMutex
	db       *bolt.DB
	seed     [32]byte
	keep     uint64
	maxBytes int64
	changed  chan struct{}
}

// OpenHistory 打开独占的 bbolt 文件，已有文件必须与 service 匹配。
// 每主题保留最近 1 到 1024 条，0 代表 256。减小窗口会立即裁剪，增大不能找回旧条目。
func OpenHistory(path, service string, retention int) (*History, error) {
	return OpenHistoryWithLimit(path, service, retention, 0)
}

// OpenHistoryWithLimit 达到数据库页分配高水位后拒绝新发布，不影响读取。
func OpenHistoryWithLimit(path, service string, retention int, maxBytes int64) (*History, error) {
	if maxBytes < 0 || path == "" || service == "" || retention < 0 || retention > maxRetention {
		return nil, ErrInvalid
	}
	if retention == 0 {
		retention = defaultRetention
	}
	fi, err := os.Lstat(path)
	create := errors.Is(err, os.ErrNotExist)
	if err != nil && !create {
		return nil, err
	}
	if !create && (!fi.Mode().IsRegular() || fi.Size() == 0) {
		return nil, errBadHistory
	}

	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	h := &History{maxBytes: maxBytes, db: db, keep: uint64(retention), changed: make(chan struct{})}
	err = db.Update(func(tx *bolt.Tx) error {
		if k, _ := tx.Cursor().First(); create && k == nil {
			meta, err := tx.CreateBucket(historyMeta)
			if err != nil {
				return err
			}
			if err = meta.Put(historyService, []byte(service)); err != nil {
				return err
			}
			if _, err = rand.Read(h.seed[:]); err != nil {
				return err
			}
			if err = meta.Put(historySeed, h.seed[:]); err != nil {
				return err
			}
			_, err = tx.CreateBucket(historyTopics)
			return err
		}
		meta, topics := tx.Bucket(historyMeta), tx.Bucket(historyTopics)
		if meta == nil || topics == nil || !bytes.Equal(meta.Get(historyService), []byte(service)) {
			return errBadHistory
		}
		seed := meta.Get(historySeed)
		if len(seed) != len(h.seed) {
			return errBadHistory
		}
		copy(h.seed[:], seed)
		return h.restore(topics)
	})
	if err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return h, nil
}

// 根桶的序号只计已发布过消息的主题，子桶的序号是该主题的最后一次发布。
// 只接受连续、非空且以桶序号结束的历史，避免静默跳过中间缺失的事件。
func (h *History) restore(topics *bolt.Bucket) error {
	var names []string
	if err := topics.ForEach(func(k, v []byte) error {
		if v != nil || !validTopic(string(k)) || len(names) >= maxHistoryTopics {
			return errBadHistory
		}
		names = append(names, string(k))
		return nil
	}); err != nil {
		return err
	}
	if uint64(len(names)) != topics.Sequence() {
		return errBadHistory
	}
	for _, name := range names {
		b := topics.Bucket([]byte(name))
		if b == nil {
			return errBadHistory
		}
		var first, last, count uint64
		if err := b.ForEach(func(k, v []byte) error {
			if len(k) != 8 || len(v) == 0 || len(v) > MaxMessage {
				return errBadHistory
			}
			n := binary.BigEndian.Uint64(k)
			if n == 0 || count >= maxRetention || (count > 0 && n != last+1) {
				return errBadHistory
			}
			if count == 0 {
				first = n
			}
			count++
			last = n
			return nil
		}); err != nil {
			return err
		}
		if count == 0 || last != b.Sequence() {
			return errBadHistory
		}
		for count > h.keep {
			if err := b.Delete(historyKey(first)); err != nil {
				return err
			}
			first++
			count--
		}
	}
	return nil
}

// Close 等待已进入事务的操作完成并唤醒全部订阅者，可重复调用。
func (h *History) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.db == nil {
		return nil
	}
	close(h.changed)
	err := h.db.Close()
	h.db = nil
	return err
}

func historyKey(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

// 空主题只派生游标，不创建桶也不消耗名额。新库使用新的种子，旧游标无法误用。
func (h *History) epoch(topic string) [16]byte {
	sum := sha256.Sum256(append(h.seed[:], topic...))
	e := [16]byte(sum[:16])
	if e == [16]byte{} {
		e[15] = 1
	}
	return e
}

// Publish 在同一事务中分配序号、存储消息和裁剪窗口，同步提交后才通知。
// 调用期间不得修改 data。若提交结果不明，重复发布可能产生另一条事件。
func (h *History) Publish(topic string, data []byte) (Cursor, error) {
	if !validTopic(topic) || len(data) == 0 || len(data) > MaxMessage {
		return Cursor{}, ErrInvalid
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.db == nil {
		return Cursor{}, ErrClosed
	}
	var seq uint64
	err := h.db.Update(func(tx *bolt.Tx) error {
		if h.maxBytes > 0 && tx.Size() >= h.maxBytes {
			return ErrCapacity
		}
		topics := tx.Bucket(historyTopics)
		b := topics.Bucket([]byte(topic))
		if b == nil {
			if topics.Sequence() >= maxHistoryTopics {
				return ErrCapacity
			}
			if _, err := topics.NextSequence(); err != nil {
				return err
			}
			var err error
			b, err = topics.CreateBucket([]byte(topic))
			if err != nil {
				return err
			}
		}
		n, err := b.NextSequence()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrCapacity
		}
		if err = b.Put(historyKey(n), data); err != nil {
			return err
		}
		if n > h.keep {
			if err = b.Delete(historyKey(n - h.keep)); err != nil {
				return err
			}
		}
		seq = n
		return nil
	})
	if err != nil {
		return Cursor{}, err
	}
	close(h.changed)
	h.changed = make(chan struct{})
	return Cursor{Epoch: h.epoch(topic), Seq: seq}, nil
}

// Start 返回第一条待投递消息之前的位置。零游标从最早保留的位置开始，
// tail 模式要求零游标并跳过当前历史。跨主题、跨库或超出窗口返回 ErrGap。
func (h *History) Start(topic string, after Cursor, tail bool) (Cursor, error) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.read(topic, after, tail, nil)
}

// Next 返回独立的消息副本，或等待下一次写入或关闭的通道。通道唤醒后需重查，
// 并非每次唤醒都来自同一主题。等待时由调用方另行监听自己的取消信号。
func (h *History) Next(topic string, after Cursor) (Event, <-chan struct{}, error) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	var event Event
	if _, err := h.read(topic, after, false, &event); err != nil {
		return Event{}, nil, err
	}
	if event.Data == nil {
		return Event{}, h.changed, nil
	}
	return event, nil, nil
}

// 调用时持读锁，将历史查询与等待通道的取得放在同一个临界区内，避免漏通知。
func (h *History) read(topic string, after Cursor, tail bool, event *Event) (Cursor, error) {
	if h.db == nil {
		return Cursor{}, ErrClosed
	}
	if !validTopic(topic) || (tail && after != (Cursor{})) {
		return Cursor{}, ErrInvalid
	}
	epoch := h.epoch(topic)
	err := h.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(historyTopics).Bucket([]byte(topic))
		var base, last uint64
		if b != nil {
			k, _ := b.Cursor().First()
			if len(k) != 8 {
				return errBadHistory
			}
			base = binary.BigEndian.Uint64(k) - 1
			last = b.Sequence()
		}
		switch {
		case tail:
			after = Cursor{Epoch: epoch, Seq: last}
		case after == (Cursor{}):
			after = Cursor{Epoch: epoch, Seq: base}
		case after.Epoch != epoch || after.Seq < base || after.Seq > last:
			return ErrGap
		}
		if event != nil && after.Seq < last {
			n := after.Seq + 1
			data := b.Get(historyKey(n))
			if len(data) == 0 {
				return errBadHistory
			}
			*event = Event{Cursor: Cursor{Epoch: epoch, Seq: n}, Data: bytes.Clone(data)}
		}
		return nil
	})
	if err != nil {
		return Cursor{}, err
	}
	return after, nil
}
