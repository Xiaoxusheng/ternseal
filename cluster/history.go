package cluster

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/hashicorp/raft"
	raftbolt "github.com/hashicorp/raft-boltdb/v2"
)

// 已裁剪日志后，回退到更早的快照可能产生历史缺口。只允许恢复最新一份。
type latestOnly struct{ raft.SnapshotStore }

func (s latestOnly) List() ([]*raft.SnapshotMeta, error) {
	list, err := s.SnapshotStore.List()
	if err != nil {
		return nil, err
	}
	return list[:min(1, len(list))], nil
}

// raft-boltdb 的 GetUint64 要求值至少有 8 字节。读取原始值后先验长度。
func validVote(db *raftbolt.BoltStore, c config, current uint64) bool {
	term, termErr := db.Get([]byte("LastVoteTerm"))
	candidate, candErr := db.Get([]byte("LastVoteCand"))
	if errors.Is(termErr, raftbolt.ErrKeyNotFound) && errors.Is(candErr, raftbolt.ErrKeyNotFound) {
		return true // 尚未投过票
	}
	if termErr != nil || candErr != nil || len(term) != 8 {
		return false
	}
	if voted := binary.BigEndian.Uint64(term); voted == 0 || voted > current {
		return false
	}
	for _, m := range c.Members {
		if string(candidate) == m.Peer {
			return true
		}
	}
	return false
}

// Raft 的 CRC 只保护 state.bin。必须用实际目录名核对 meta.json 中的日志位置，
// 防止损坏的 Index 把本应重放的日志标记为已应用。
func checkSnapshotDirs(dir string, c config, ss raft.SnapshotStore, head *raft.SnapshotMeta) error {
	entries, err := os.ReadDir(filepath.Join(dir, "snapshots"))
	if err != nil {
		return err
	}
	found := false
	// FileSnapshotStore 会跳过元信息不可读的目录。不可默默选择次新快照。
	for _, e := range entries {
		if !e.IsDir() || strings.HasSuffix(e.Name(), ".tmp") {
			continue
		}
		var t, i, stamp uint64
		name := e.Name()
		if _, err := fmt.Sscanf(name, "%d-%d-%d", &t, &i, &stamp); err != nil || name != fmt.Sprintf("%d-%d-%d", t, i, stamp) ||
			head == nil || i > head.Index || t > head.Term {
			return errState
		}
		if i < head.Index {
			continue
		}
		if t != head.Term {
			return errState
		}
		meta := head
		if name == head.ID {
			found = true
		} else {
			// InstallSnapshot 的成功响应丢失后，重试可能留下同一位置的两份有效快照。
			other, r, err := ss.Open(name)
			if err != nil {
				return errors.Join(errState, err)
			}
			if err := r.Close(); err != nil {
				return err
			}
			meta = other
		}
		info, err := os.Stat(filepath.Join(dir, "snapshots", name, "state.bin"))
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || meta.Size != info.Size() ||
			meta.ID != name || meta.Version != 1 || meta.Index != i || meta.Term != t ||
			meta.ConfigurationIndex != 1 || !slices.Equal(meta.Configuration.Servers, c.voters().Servers) {
			return errState
		}
	}
	if head != nil && !found {
		return errState
	}
	return nil
}

func history(dir string, c config, db *raftbolt.BoltStore) (raft.SnapshotStore, error) {
	binding, err := db.Get(bindingKey)
	if err != nil || !bytes.Equal(binding, c.bind()) {
		return nil, errors.Join(errState, err)
	}
	// 在开放投票和服务前确认持久化的节点身份、投票任期和配置。
	termBytes, err := db.Get([]byte("CurrentTerm"))
	if err != nil || len(termBytes) != 8 {
		return nil, errState
	}
	term := binary.BigEndian.Uint64(termBytes)
	if term == 0 || !validVote(db, c, term) {
		return nil, errState
	}
	ss, err := raft.NewFileSnapshotStore(dir, 2, io.Discard)
	if err != nil {
		return nil, err
	}
	list, err := ss.List()
	if err != nil {
		return nil, err
	}
	var index, prev uint64
	var head *raft.SnapshotMeta
	if len(list) > 0 {
		head = list[0]
		if head.Term == 0 || head.Term > term || head.Index == 0 || head.Index == ^uint64(0) {
			return nil, errState
		}
		index, prev = head.Index, head.Term
	}
	if err := checkSnapshotDirs(dir, c, ss, head); err != nil {
		return nil, err
	}
	first, err := db.FirstIndex()
	if err != nil {
		return nil, err
	}
	last, err := db.LastIndex()
	if err != nil {
		return nil, err
	}
	if first > index+1 || last == 0 && index == 0 || last < first || last == ^uint64(0) {
		return nil, errState
	}
	for i := index + 1; i <= last; i++ {
		var entry raft.Log
		if err := db.GetLog(i, &entry); err != nil || entry.Index != i || entry.Term == 0 || entry.Term < prev || entry.Term > term {
			return nil, errState
		}
		if i == 1 {
			if entry.Type != raft.LogConfiguration || !bytes.Equal(entry.Data, raft.EncodeConfiguration(c.voters())) {
				return nil, errState
			}
		} else if entry.Type != raft.LogCommand && (entry.Type != raft.LogNoop && entry.Type != raft.LogBarrier || len(entry.Data) != 0) {
			// 空日志和读屏障不携带数据，类型损坏不能让业务命令绕过校验和重放。
			return nil, errState
		}
		if entry.Type == raft.LogCommand {
			if _, err := decodeCommand(entry.Data); err != nil {
				return nil, errState
			}
		}
		prev = entry.Term
	}
	return latestOnly{ss}, nil
}
