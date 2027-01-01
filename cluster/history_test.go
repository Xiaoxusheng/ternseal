package cluster

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/hashicorp/raft"
	raftbolt "github.com/hashicorp/raft-boltdb/v2"
)

func historyFixture(t *testing.T) (string, config, *raftbolt.BoltStore) {
	t.Helper()
	dir := t.TempDir()
	c := config{ID: "n1", Members: [3]Member{
		{Peer: "127.0.0.1:7101"}, {Peer: "127.0.0.1:7102"}, {Peer: "127.0.0.1:7103"},
	}}
	if err := c.seed(dir); err != nil {
		t.Fatal(err)
	}
	db, err := openLog(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.SetUint64([]byte("CurrentTerm"), 3); err != nil {
		t.Fatal(err)
	}
	return dir, c, db
}

func TestHistoryVotes(t *testing.T) {
	for _, tc := range []struct {
		name      string
		term      int
		candidate string
		ok        bool
	}{
		{"no-vote", -1, "", true},
		{"previous", 2, "127.0.0.1:7102", true},
		{"self", 3, "127.0.0.1:7101", true},
		{"no-term", -1, "127.0.0.1:7101", false},
		{"no-candidate", 3, "", false},
		{"short", -2, "127.0.0.1:7102", false},
		{"zero", 0, "127.0.0.1:7102", false},
		{"future", 4, "127.0.0.1:7102", false},
		{"unknown", 2, "127.0.0.1:7999", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, c, db := historyFixture(t)
			var err error
			if tc.term == -2 {
				err = db.Set([]byte("LastVoteTerm"), []byte{1})
			} else if tc.term >= 0 {
				err = db.SetUint64([]byte("LastVoteTerm"), uint64(tc.term))
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.candidate != "" {
				if err := db.Set([]byte("LastVoteCand"), []byte(tc.candidate)); err != nil {
					t.Fatal(err)
				}
			}
			_, err = history(dir, c, db)
			if tc.ok && err != nil || !tc.ok && !errors.Is(err, errState) {
				t.Fatalf("valid=%v: %v", tc.ok, err)
			}
		})
	}
}

func TestHistoryRejectsRelabeledCommand(t *testing.T) {
	for _, kind := range []raft.LogType{raft.LogNoop, raft.LogBarrier} {
		t.Run(kind.String(), func(t *testing.T) {
			dir, c, db := historyFixture(t)
			entry := fsmEntry(t, fsmCall(1), testFSMTime)
			entry.Index, entry.Term, entry.Type = 2, 2, kind
			if err := db.StoreLog(entry); err != nil {
				t.Fatal(err)
			}
			if _, err := history(dir, c, db); !errors.Is(err, errState) {
				t.Fatal("accepted mislabeled command", err)
			}
		})
	}
}

func TestHistorySnapshotPosition(t *testing.T) {
	dir, c, db := historyFixture(t)
	for i := uint64(2); i <= 5; i++ {
		if err := db.StoreLog(&raft.Log{Index: i, Term: 2, Type: raft.LogBarrier}); err != nil {
			t.Fatal(err)
		}
	}
	ss, err := raft.NewFileSnapshotStore(dir, 2, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	_, transport := raft.NewInmemTransport(raft.ServerAddress(c.local().Peer))
	defer transport.Close()
	sink, err := ss.Create(1, 3, 2, c.voters(), 1, transport)
	if err != nil {
		t.Fatal(err)
	}
	image := []byte("test snapshot")
	if _, err := sink.Write(image); err != nil {
		t.Fatal(err)
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	original := filepath.Join(dir, "snapshots", sink.ID(), "meta.json")
	data, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	writeMeta := func(path, key string, value any) {
		t.Helper()
		var fields map[string]any
		if err := json.Unmarshal(data, &fields); err != nil {
			t.Fatal(err)
		}
		fields[key] = value
		updated, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, updated, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for key, value := range map[string]any{"Index": 5, "Term": 3, "Size": 1, "ID": "2-3-1"} {
		writeMeta(original, key, value)
		if _, err := history(dir, c, db); !errors.Is(err, errState) {
			t.Fatalf("invalid %s accepted: %v", key, err)
		}
	}
	if err := os.WriteFile(original, data, 0600); err != nil {
		t.Fatal(err)
	}
	// 模拟同一快照安装两次，两份目录时间戳不同。
	const second = "2-3-9999999999999"
	path := filepath.Join(dir, "snapshots", second)
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	writeMeta(filepath.Join(path, "meta.json"), "ID", second)
	if err := os.WriteFile(filepath.Join(path, "state.bin"), image, 0600); err != nil {
		t.Fatal(err)
	}
	store, err := history(dir, c, db)
	if err != nil {
		t.Fatal(err)
	}
	list, err := store.List()
	if err != nil || len(list) != 1 || list[0].ID != second {
		t.Fatal("expected latest snapshot", list, err)
	}
	writeMeta(original, "Size", 1)
	if _, err := history(dir, c, db); !errors.Is(err, errState) {
		t.Fatalf("accepted malformed duplicate: %v", err)
	}
}
