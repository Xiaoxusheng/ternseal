package cluster

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Xiaoxusheng/ternseal/store"
	"github.com/Xiaoxusheng/ternseal/wire"
	"github.com/hashicorp/raft"
)

var (
	_      raft.FSM = (*stateMachine)(nil)
	errFSM          = errors.New("tern: invalid or unavailable replicated state")
)

const (
	commandMagic  = "TRC1"
	snapshotMagic = "TRS1"
	identityLimit = 4096
)

// 复制主节点已认证的身份、裁决时间和原始请求。重放时不得重新取本地时钟或权限。
func encodeCommand(id store.Identity, req wire.Message, now time.Time) ([]byte, error) {
	at := now.UnixMilli()
	if at < 0 || len(id.Tenant) == 0 || len(id.Tenant) > identityLimit ||
		len(id.Principal) == 0 || len(id.Principal) > identityLimit || !req.Code.IsRequest() || req.Code == wire.Read {
		return nil, errFSM
	}
	raw, err := wire.Encode(req)
	if err != nil {
		return nil, err
	}
	data := make([]byte, 0, 16+len(id.Tenant)+len(id.Principal)+len(raw)+sha256.Size)
	data = append(data, commandMagic...)
	data = binary.BigEndian.AppendUint64(data, uint64(at))
	data = binary.BigEndian.AppendUint16(data, uint16(len(id.Tenant)))
	data = binary.BigEndian.AppendUint16(data, uint16(len(id.Principal)))
	data = append(data, id.Tenant...)
	data = append(data, id.Principal...)
	data = append(data, raw...)
	sum := sha256.Sum256(data)
	return append(data, sum[:]...), nil
}

type command struct {
	id  store.Identity
	req wire.Message
	at  int64
}

func decodeCommand(data []byte) (command, error) {
	end := len(data) - sha256.Size
	if end < 16+wire.HeaderSize || end > 16+2*identityLimit+wire.HeaderSize+wire.MaxMetadata+wire.MaxBody || string(data[:4]) != commandMagic {
		return command{}, errFSM
	}
	hash := sha256.Sum256(data[:end])
	if !bytes.Equal(hash[:], data[end:]) {
		return command{}, errFSM
	}
	at := int64(binary.BigEndian.Uint64(data[4:]))
	n, m := int(binary.BigEndian.Uint16(data[12:])), int(binary.BigEndian.Uint16(data[14:]))
	if at < 0 || n < 1 || n > identityLimit || m < 1 || m > identityLimit || 16+n+m > end {
		return command{}, errFSM
	}
	id := store.Identity{Tenant: string(data[16 : 16+n]), Principal: string(data[16+n : 16+n+m])}
	req, err := wire.Decode(data[16+n+m : end])
	if err != nil || !req.Code.IsRequest() || req.Code == wire.Read {
		return command{}, errFSM
	}
	return command{id: id, req: req, at: at}, nil
}

// 业务库只是已提交日志的派生状态。磁盘错误后拒绝继续应用、读取或生成快照，
// 由上层关闭本节点，重启时重新从 Raft 的快照和已提交日志构建。
type stateMachine struct {
	mu           sync.RWMutex
	broken       atomic.Bool
	dir, service string
	db           *store.Store
	at           int64
}

func newFSM(dir, service string) (*stateMachine, error) {
	tmp, err := os.MkdirTemp(dir, ".tern-fsm-")
	if err != nil {
		return nil, err
	}
	f := &stateMachine{dir: tmp, service: service}
	f.db, err = f.open()
	if err != nil {
		return nil, errors.Join(err, os.RemoveAll(tmp))
	}
	return f, nil
}

func (f *stateMachine) open() (*store.Store, error) {
	return store.Open(filepath.Join(f.dir, "applied.db"), store.Options{
		Service:   f.service,
		Now:       func() time.Time { return time.UnixMilli(f.at) },
		Authorize: func(store.Identity, wire.Message) bool { return true },
	})
}

func (f *stateMachine) failed() bool { return f.broken.Load() }

func (f *stateMachine) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.broken.Store(true)
	if f.db == nil {
		return nil
	}
	err := f.db.Close()
	f.db = nil
	return errors.Join(err, os.RemoveAll(f.dir))
}

func (f *stateMachine) Apply(log *raft.Log) any {
	f.mu.Lock()
	defer f.mu.Unlock()
	unavailable := wire.Message{Code: wire.Unavailable}
	if f.failed() {
		return unavailable
	}
	if log == nil || log.Type != raft.LogCommand {
		f.broken.Store(true)
		return unavailable
	}
	cmd, err := decodeCommand(log.Data)
	if err != nil {
		f.broken.Store(true)
		return unavailable
	}
	// 新主时钟落后或并发命令先后颠倒时，所有副本作相同裁决，保留已有水位。
	if cmd.at < f.at {
		return unavailable
	}
	f.at = cmd.at
	res := f.db.Handle(cmd.id, cmd.req)
	if res.Code == wire.Unavailable {
		f.broken.Store(true)
	}
	return res
}

func (f *stateMachine) read(id store.Identity, req wire.Message) wire.Message {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.failed() || req.Code != wire.Read {
		return wire.Message{Code: wire.Unavailable}
	}
	res := f.db.Handle(id, req)
	if res.Code == wire.Unavailable {
		f.broken.Store(true)
	}
	return res
}

// Snapshot 的调用点固定已应用的日志位置。必须在返回之前冻结映像，
// 因为 Persist 与后续 Apply 会并行，不能到 Persist 时才读活动库。
type fsmSnapshot struct {
	dir    string
	record store.SnapshotRecord
	at     int64
}

func (f *stateMachine) Snapshot() (raft.FSMSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failed() {
		return nil, errFSM
	}
	tmp, err := os.MkdirTemp(f.dir, "checkpoint-")
	if err != nil {
		return nil, err
	}
	rec, err := f.db.Backup(filepath.Join(tmp, "image"))
	if err != nil {
		f.broken.Store(true)
		return nil, errors.Join(err, os.RemoveAll(tmp))
	}
	return &fsmSnapshot{dir: tmp, record: rec, at: f.at}, nil
}

func (s *fsmSnapshot) Release() { _ = os.RemoveAll(s.dir) }

// 定长头绑定格式、服务、时间水位、事务号、正文长度和摘要。摘要用于发现
// 拷贝或存储损坏，快照来源由节点间双向认证和本机文件权限保证。
const (
	serviceOffset      = len(snapshotMagic) + 3*8
	imageOffset        = serviceOffset + sha256.Size
	checksumOffset     = imageOffset + sha256.Size
	snapshotHeaderSize = checksumOffset + sha256.Size
)

func (s *fsmSnapshot) header() []byte {
	head := make([]byte, 0, snapshotHeaderSize)
	head = append(head, snapshotMagic...)
	head = binary.BigEndian.AppendUint64(head, uint64(s.at))
	head = binary.BigEndian.AppendUint64(head, uint64(s.record.TxID))
	head = binary.BigEndian.AppendUint64(head, uint64(s.record.Bytes))
	svc := sha256.Sum256([]byte(s.record.Service))
	head = append(head, svc[:]...)
	head = append(head, s.record.SHA256[:]...)
	sum := sha256.Sum256(head)
	return append(head, sum[:]...)
}

func (s *fsmSnapshot) Persist(sink raft.SnapshotSink) (err error) {
	defer func() {
		if err != nil {
			err = errors.Join(err, sink.Cancel())
		}
	}()
	src, err := os.Open(filepath.Join(s.dir, "image"))
	if err != nil {
		return err
	}
	defer src.Close()
	if n, err := sink.Write(s.header()); err != nil {
		return err
	} else if n != snapshotHeaderSize {
		return io.ErrShortWrite
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(sink, h), src)
	if err != nil {
		return err
	}
	if n != s.record.Bytes || !bytes.Equal(h.Sum(nil), s.record.SHA256[:]) {
		return errFSM
	}
	return sink.Close()
}

func (f *stateMachine) Restore(src io.ReadCloser) (err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	defer func() {
		if err != nil {
			f.broken.Store(true)
		}
	}()
	defer src.Close()
	if f.failed() {
		return errFSM
	}
	var head [snapshotHeaderSize]byte
	if _, err := io.ReadFull(src, head[:]); err != nil {
		return err
	}
	sum := sha256.Sum256(head[:checksumOffset])
	svc := sha256.Sum256([]byte(f.service))
	if string(head[:4]) != snapshotMagic || !bytes.Equal(head[serviceOffset:imageOffset], svc[:]) ||
		!bytes.Equal(head[checksumOffset:], sum[:]) {
		return errFSM
	}
	at := int64(binary.BigEndian.Uint64(head[4:]))
	rec := store.SnapshotRecord{
		Service: f.service,
		TxID:    int(binary.BigEndian.Uint64(head[12:])),
		Bytes:   int64(binary.BigEndian.Uint64(head[20:])),
		SHA256:  [sha256.Size]byte(head[imageOffset:checksumOffset]),
	}
	if at < f.at || rec.TxID <= 0 || rec.Bytes <= 0 {
		return errFSM
	}
	img, err := os.CreateTemp(f.dir, "incoming-")
	if err != nil {
		return err
	}
	defer os.Remove(img.Name())
	_, err = io.CopyN(img, src, rec.Bytes)
	if err = errors.Join(err, img.Close()); err != nil {
		return err
	}
	var extra [1]byte
	if n, e := io.ReadFull(src, extra[:]); n != 0 || e != io.EOF {
		return errFSM
	}
	// 先独立校验文件，再替换派生库。任何一步失败都要停止服务。
	path := filepath.Join(f.dir, "applied.db")
	next := path + ".next"
	if err = store.RestoreSnapshot(img.Name(), next, rec); err != nil {
		return err
	}
	if err = f.db.Close(); err != nil {
		return err
	}
	if err = os.Remove(path); err != nil {
		return err
	}
	if err = os.Rename(next, path); err != nil {
		return err
	}
	db, err := f.open()
	if err != nil {
		return err
	}
	f.db = db
	f.at = at
	return nil
}
