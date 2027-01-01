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
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/store"
	"github.com/Xiaoxusheng/ternseal/wire"
	"github.com/hashicorp/raft"
)

const testFSMTime int64 = 1700000000000

var testFSMID = store.Identity{Tenant: "trial", Principal: "writer"}

func testFSM(t *testing.T, dir, service string) *stateMachine {
	t.Helper()
	f, err := newFSM(dir, service)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	})
	return f
}

func fsmCall(n uint64) wire.Message {
	op := make([]byte, 24)
	binary.BigEndian.PutUint64(op, uint64(testFSMTime))
	binary.BigEndian.PutUint64(op[16:], n)
	return wire.Message{Code: wire.Call, Fields: map[byte][]byte{wire.Op: op, wire.Target: []byte("/jobs"), wire.Format: {3}}, Body: []byte(`{"kind":"trial"}`)}
}

func fsmRef(t *testing.T, req wire.Message, action wire.Code) wire.Message {
	t.Helper()
	raw, err := wire.Encode(req)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(raw)
	return wire.Message{Code: action, Fields: map[byte][]byte{
		wire.Target: req.Fields[wire.Target], wire.Op: req.Fields[wire.Op],
		wire.Ref: append(binary.BigEndian.AppendUint16(nil, uint16(req.Code)), h[:]...),
	}}
}

func fsmRead(path string) wire.Message {
	return wire.Message{Code: wire.Read, Fields: map[byte][]byte{wire.Target: []byte(path)}}
}

func fsmEntry(t *testing.T, m wire.Message, at int64) *raft.Log {
	t.Helper()
	b, err := encodeCommand(testFSMID, m, time.UnixMilli(at))
	if err != nil {
		t.Fatal(err)
	}
	return &raft.Log{Type: raft.LogCommand, Data: b}
}

func fsmWant(t *testing.T, f *stateMachine, m wire.Message, at int64, code wire.Code) wire.Message {
	t.Helper()
	var got wire.Message
	if m.Code == wire.Read {
		got = f.read(testFSMID, m)
	} else {
		got = f.Apply(fsmEntry(t, m, at)).(wire.Message)
	}
	if got.Code != code {
		t.Fatalf("%s: got %s, want %s", m.Code, got.Code, code)
	}
	return got
}

type testFSMSink struct {
	bytes.Buffer
	closed, canceled     bool
	failWrite, failClose bool
}

func (s *testFSMSink) ID() string { return "test" }
func (s *testFSMSink) Write(p []byte) (int, error) {
	if s.failWrite && s.Len() > 0 {
		return 0, io.ErrShortWrite
	}
	return s.Buffer.Write(p)
}
func (s *testFSMSink) Cancel() error { s.canceled = true; return nil }
func (s *testFSMSink) Close() error {
	if s.failClose {
		return io.ErrClosedPipe
	}
	s.closed = true
	return nil
}

func fsmImage(t *testing.T, s raft.FSMSnapshot) []byte {
	t.Helper()
	defer s.Release()
	sink := new(testFSMSink)
	if err := s.Persist(sink); err != nil {
		t.Fatal(err)
	}
	if !sink.closed || sink.canceled {
		t.Fatal("missing complete snapshot")
	}
	return sink.Bytes()
}

func TestFSMReplayAndSnapshot(t *testing.T) {
	root := t.TempDir()
	f := testFSM(t, root, "trial")
	a, b, c := fsmCall(1), fsmCall(2), fsmCall(3)
	one := fsmWant(t, f, a, testFSMTime, wire.Result)
	fsmWant(t, f, fsmRef(t, b, wire.Seal), testFSMTime+5, wire.Sealed)
	snap, err := f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	// 在 Persist 前完成第三笔调用，后接管节点只能从后续日志里看到它。
	two := fsmWant(t, f, c, testFSMTime+6, wire.Result)
	img := fsmImage(t, snap)
	if _, err := os.Stat(snap.(*fsmSnapshot).dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("snapshot not released")
	}
	fsmWant(t, f, fsmRead("/jobs/2"), 0, wire.Value)

	// 即使目录中已有旧业务库，重开仍从空状态开始。
	g := testFSM(t, root, "trial")
	fsmWant(t, g, fsmRead("/jobs/1"), 0, wire.Missing)
	if err := g.Restore(io.NopCloser(bytes.NewReader(img))); err != nil {
		t.Fatal(err)
	}
	fsmWant(t, g, fsmRead("/jobs/1"), 0, wire.Value)
	fsmWant(t, g, fsmRead("/jobs/2"), 0, wire.Missing)
	fsmWant(t, g, c, testFSMTime+4, wire.Unavailable)
	if g.failed() {
		t.Fatal("temporary clock rollback poisoned replica")
	}
	check := fsmRef(t, a, wire.Check)
	if got := fsmWant(t, g, check, testFSMTime+5, wire.Result); !bytes.Equal(got.Body, one.Body) {
		t.Fatal("changed result")
	}
	fsmWant(t, g, b, testFSMTime+5, wire.Sealed)
	fsmWant(t, g, fsmRef(t, c, wire.Check), testFSMTime+5, wire.Unseen)
	if got := fsmWant(t, g, c, testFSMTime+6, wire.Result); !bytes.Equal(got.Body, two.Body) {
		t.Fatal("changed next job")
	}
	fsmWant(t, g, c, testFSMTime+6, wire.Result)
	fsmWant(t, g, fsmRead("/jobs/3"), 0, wire.Missing)
	// 使用日志时刻判定到期；测试机当前时间不会影响重放。
	fsmWant(t, g, check, testFSMTime+86400000, wire.Expired)
	fsmWant(t, g, a, testFSMTime+7, wire.Unavailable)
	fsmWant(t, g, a, testFSMTime+86400001, wire.Expired)
}

func TestFSMRejectsBadState(t *testing.T) {
	f := testFSM(t, t.TempDir(), "trial")
	fsmWant(t, f, fsmCall(1), testFSMTime, wire.Result)
	snap, err := f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	img := fsmImage(t, snap)
	for _, kind := range []string{"header", "image", "short", "extra", "service", "rollback", "truncated-header"} {
		t.Run(kind, func(t *testing.T) {
			data := bytes.Clone(img)
			service := "trial"
			switch kind {
			case "header":
				data[8] ^= 1
			case "image":
				data[len(data)-1] ^= 1
			case "short":
				data = data[:len(data)-1]
			case "extra":
				data = append(data, 0)
			case "service":
				service = "wrong"
			case "truncated-header":
				data = data[:12]
			}
			g := testFSM(t, t.TempDir(), service)
			if kind == "rollback" {
				fsmWant(t, g, fsmCall(2), testFSMTime+1, wire.Result)
			}
			if err := g.Restore(io.NopCloser(bytes.NewReader(data))); err == nil {
				t.Fatal("accepted invalid snapshot")
			}
			requireBroken(t, g)
		})
	}
	for _, kind := range []string{"command", "log-type", "closed"} {
		t.Run(kind, func(t *testing.T) {
			g := testFSM(t, t.TempDir(), "trial")
			entry := fsmEntry(t, fsmCall(1), testFSMTime)
			switch kind {
			case "command":
				entry.Data[7] ^= 1
			case "log-type":
				entry.Type = raft.LogNoop
			case "closed":
				if err := g.db.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if got := g.Apply(entry).(wire.Message); got.Code != wire.Unavailable {
				t.Fatal(got.Code)
			}
			requireBroken(t, g)
		})
	}
}

func requireBroken(t *testing.T, g *stateMachine) {
	t.Helper()
	if !g.failed() {
		t.Fatal("not marked failed")
	}
	fsmWant(t, g, fsmCall(2), testFSMTime+1, wire.Unavailable)
	fsmWant(t, g, fsmRead("/jobs/1"), 0, wire.Unavailable)
	if s, err := g.Snapshot(); err == nil {
		s.Release()
		t.Fatal("published from broken replica")
	}
}

func TestFSMSnapshotWriteFailure(t *testing.T) {
	f := testFSM(t, t.TempDir(), "trial")
	snap, err := f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Release()
	for _, sink := range []*testFSMSink{{failWrite: true}, {failClose: true}} {
		if err := snap.Persist(sink); err == nil || !sink.canceled || sink.closed {
			t.Fatal("failed sink not canceled")
		}
	}
	if err := os.Truncate(filepath.Join(snap.(*fsmSnapshot).dir, "image"), 2); err != nil {
		t.Fatal(err)
	}
	sink := new(testFSMSink)
	if err := snap.Persist(sink); err == nil || !sink.canceled {
		t.Fatal("published damaged staged image")
	}
	fsmWant(t, f, fsmCall(1), testFSMTime, wire.Result)
}

func TestFSMSnapshotClosedStore(t *testing.T) {
	f := testFSM(t, t.TempDir(), "trial")
	if err := f.db.Close(); err != nil {
		t.Fatal(err)
	}
	if s, err := f.Snapshot(); err == nil {
		s.Release()
		t.Fatal("snapshot after storage failure")
	}
	requireBroken(t, f)
}

func TestFSMConcurrentReadApplyAndPersist(t *testing.T) {
	f := testFSM(t, t.TempDir(), "trial")
	entry := fsmEntry(t, fsmCall(1), testFSMTime)
	fsmWant(t, f, fsmCall(1), testFSMTime, wire.Result)
	snap, err := f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Release()
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := snap.Persist(new(testFSMSink)); err != nil {
			t.Error(err)
		}
	})
	wg.Go(func() {
		for range 8 {
			if got := f.read(testFSMID, fsmRead("/jobs/1")); got.Code != wire.Value {
				t.Error(got.Code)
			}
		}
	})
	for range 4 {
		if got := f.Apply(entry).(wire.Message); got.Code != wire.Result {
			t.Fatal(got.Code)
		}
	}
	wg.Wait()
}

func TestFSMCommandDomain(t *testing.T) {
	now := time.UnixMilli(testFSMTime)
	if _, err := encodeCommand(testFSMID, fsmRead("/x"), now); err == nil {
		t.Fatal("READ logged")
	}
	if _, err := encodeCommand(store.Identity{}, fsmCall(1), now); err == nil {
		t.Fatal("empty identity")
	}
	if _, err := encodeCommand(testFSMID, fsmCall(1), time.UnixMilli(-1)); err == nil {
		t.Fatal("negative timestamp")
	}
	req := fsmCall(1)
	req.Code = wire.Put
	req.Body = bytes.Repeat([]byte{'x'}, wire.MaxBody)
	req.Fields[wire.Format] = []byte{1}
	req.Fields[wire.Target] = []byte("/payload")
	raw, err := encodeCommand(testFSMID, req, now)
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := decodeCommand(raw)
	if err != nil || cmd.id != testFSMID || cmd.at != testFSMTime || !bytes.Equal(cmd.req.Body, req.Body) {
		t.Fatal("command round trip")
	}
	for _, bad := range [][]byte{nil, raw[:8], raw[:len(raw)-1], append(raw, 1)} {
		if _, err := decodeCommand(bad); err == nil {
			t.Fatal("decoded corrupt command")
		}
	}
}
