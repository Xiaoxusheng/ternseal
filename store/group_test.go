package store

import (
	"bytes"
	"encoding/binary"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
	bolt "go.etcd.io/bbolt"
)

// 用一个外部写事务固定首位调用者，后续请求按指定顺序排队，避免用睡眠猜测批次。
// 占位请求是 CHECK，不消耗业务序号。释放写锁后，各请求仍走实际 Handle 和同步提交。
func queueWrites(t *testing.T, s *Store, blocked func(), requests ...wire.Message) []wire.Message {
	t.Helper()
	if len(requests) > maxQueued || !s.opts.GroupCommit {
		t.Fatal("invalid queue setup")
	}
	tx, err := s.db.Begin(true)
	if err != nil {
		t.Fatal(err)
	}
	responses := make([]wire.Message, len(requests)+1)
	var wg sync.WaitGroup
	release := sync.OnceFunc(func() {
		if err := tx.Rollback(); err != nil {
			t.Error(err)
		}
		wg.Wait()
	})
	defer release()
	check := requestRef(t, wire.Check, message(wire.Call, "/jobs", 0))
	deadline := time.Now().Add(5 * time.Second)
	for i, req := range append([]wire.Message{check}, requests...) {
		wg.Go(func() { responses[i] = s.Handle(alice, req) })
		for {
			s.queue.mu.Lock()
			ready := s.queue.active && len(s.queue.pending) == i
			s.queue.mu.Unlock()
			if ready {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("request %d never queued", i)
			}
			runtime.Gosched()
		}
	}
	if blocked != nil {
		blocked()
	}
	release()
	if responses[0].Code != wire.Unseen {
		t.Fatalf("placeholder CHECK: %s", responses[0].Code)
	}
	return responses[1:]
}

func TestGroupCommitBounded(t *testing.T) {
	opts := defaults()
	opts.GroupCommit = true
	path := filepath.Join(t.TempDir(), "group.db")
	s := openTest(t, path, opts)
	start := lastCommit(t, s)
	calls := make([]wire.Message, maxQueued)
	for i := range calls {
		calls[i] = message(wire.Call, "/jobs", uint64(i+1))
	}
	overflow := message(wire.Call, "/jobs", maxQueued+1)
	replies := queueWrites(t, s, func() {
		expect(t, s, alice, overflow, wire.Busy)
	}, calls...)
	if got, want := lastCommit(t, s)-start, 1+(maxQueued+maxGroup-1)/maxGroup; got != want {
		t.Fatalf("commits %d, want %d", got, want)
	}
	for i, reply := range replies {
		if reply.Code != wire.Result || string(reply.Body) != "{\"job\":"+strconv.Itoa(i+1)+"}" {
			t.Fatalf("reply %d: %s %s", i, reply.Code, reply.Body)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTest(t, path, defaults())
	expect(t, s, alice, requestRef(t, wire.Check, overflow), wire.Unseen)
	for _, i := range []int{0, maxGroup, maxQueued - 1} {
		if got := expect(t, s, alice, calls[i], wire.Result); !bytes.Equal(got.Body, replies[i].Body) {
			t.Fatal("lost committed receipt", i)
		}
	}
	expect(t, s, alice, message(wire.Read, "/jobs/"+strconv.Itoa(maxQueued+1), 0), wire.Missing)
}

func TestGroupCommitSerialOrder(t *testing.T) {
	opts := defaults()
	opts.GroupCommit = true
	var revoked atomic.Bool
	opts.Authorize = func(_ Identity, m wire.Message) bool {
		return string(m.Fields[wire.Target]) != "/private" || !revoked.Load()
	}
	s := openTest(t, filepath.Join(t.TempDir(), "order.db"), opts)
	a := message(wire.Call, "/jobs", 1)
	b := message(wire.Call, "/jobs", 2)
	first := message(wire.Put, "/data", 3)
	second := message(wire.Put, "/data", 4)
	first.Fields[wire.Match], second.Fields[wire.Match] = make([]byte, 16), make([]byte, 16)
	res := queueWrites(t, s, func() { revoked.Store(true) },
		a, requestRef(t, wire.Check, a), requestRef(t, wire.Seal, a),
		requestRef(t, wire.Seal, b), b, first, second, message(wire.Put, "/private", 5))
	for i, want := range []wire.Code{wire.Result, wire.Result, wire.Result, wire.Sealed, wire.Sealed, wire.Stored, wire.Stale, wire.Denied} {
		if res[i].Code != want {
			t.Fatalf("reply %d: %s, want %s", i, res[i].Code, want)
		}
	}
	if !bytes.Equal(res[0].Body, res[1].Body) || !bytes.Equal(res[0].Body, res[2].Body) {
		t.Fatal("same operation returned different results")
	}
	revoked.Store(false)
	expect(t, s, alice, message(wire.Read, "/private", 0), wire.Missing)
	expect(t, s, alice, message(wire.Read, "/jobs/2", 0), wire.Missing)
}

func TestGroupCommitRollback(t *testing.T) {
	opts := defaults()
	opts.GroupCommit = true
	var revoked atomic.Bool
	opts.Authorize = func(_ Identity, m wire.Message) bool {
		return string(m.Fields[wire.Target]) != "/private" || !revoked.Load()
	}
	s := openTest(t, filepath.Join(t.TempDir(), "rollback.db"), opts)
	a := message(wire.Call, "/jobs", 1)
	b := message(wire.Call, "/jobs", 2)
	key := append(bytes.Clone(b.Fields[wire.Op]), resourceKey(alice, []byte(alice.Principal))...)
	// 在第二笔写入制造回执存储错误，第一笔以及同组内的回放均不得报告成功。
	if err := s.db.Update(func(tx *bolt.Tx) error {
		_, err := tx.Bucket(receipts).CreateBucket(key)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	check := requestRef(t, wire.Check, a)
	// b 写入失败后，未处理的请求仍须核对排队期间的撤权。
	replies := queueWrites(t, s, func() { revoked.Store(true) }, a, check, b,
		message(wire.Put, "/private", 3), message(wire.Put, "/other", 4))
	for i, want := range []wire.Code{wire.Unavailable, wire.Unavailable, wire.Unavailable, wire.Denied, wire.Unavailable} {
		if replies[i].Code != want {
			t.Fatalf("reply %d: %s, want %s", i, replies[i].Code, want)
		}
	}
	revoked.Store(false)
	expect(t, s, alice, message(wire.Read, "/private", 0), wire.Missing)
	expect(t, s, alice, message(wire.Read, "/other", 0), wire.Missing)
	expect(t, s, alice, check, wire.Unseen)
	expect(t, s, alice, message(wire.Read, "/jobs/1", 0), wire.Missing)
	if r := expect(t, s, alice, a, wire.Result); string(r.Body) != "{\"job\":1}" {
		t.Fatal("counter not rolled back")
	}
}

func TestGroupCommitWindow(t *testing.T) {
	opts := defaults()
	opts.GroupCommit = true
	const end = int64(base + keepMS)
	var samples atomic.Int32
	opts.Now = func() time.Time {
		// 占位 CHECK、SEAL、新 CALL 均在老回执窗口内；最后的提交采样恰好过期。
		if samples.Add(1) < 4 {
			return time.UnixMilli(end - 1)
		}
		return time.UnixMilli(end)
	}
	path := filepath.Join(t.TempDir(), "window.db")
	s := openTest(t, path, opts)
	old := requestRef(t, wire.Seal, message(wire.Call, "/jobs", 1))
	fresh := message(wire.Call, "/jobs", 2)
	binary.BigEndian.PutUint64(fresh.Fields[wire.Op], uint64(end-1))
	res := queueWrites(t, s, nil, old, fresh)
	if res[0].Code != wire.Expired || res[1].Code != wire.Unavailable {
		t.Fatal("invalid group expiry", res[0].Code, res[1].Code)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	var now atomic.Int64
	opts.Now = func() time.Time { return time.UnixMilli(now.Load()) }
	s = openTest(t, path, opts)
	now.Store(end - 1)
	expect(t, s, alice, fresh, wire.Unavailable)
	now.Store(end)
	expect(t, s, alice, requestRef(t, wire.Check, fresh), wire.Unseen)
	expect(t, s, alice, message(wire.Read, "/jobs/1", 0), wire.Missing)
	expect(t, s, alice, old, wire.Expired)
	expect(t, s, alice, fresh, wire.Result)
}

func TestClockRollbackAcrossReopen(t *testing.T) {
	for _, grouped := range []bool{false, true} {
		t.Run("grouped="+strconv.FormatBool(grouped), func(t *testing.T) {
			const high = base + keepMS - 1
			opts := defaults()
			opts.GroupCommit = grouped
			var samples atomic.Int32
			opts.Now = func() time.Time {
				// 先持久化较低水位。SEAL 观察到接近到期的时间，随即发生回拨。
				if samples.Add(1) == 2 {
					return time.UnixMilli(high)
				}
				return time.UnixMilli(base + 1)
			}
			path := filepath.Join(t.TempDir(), "clock.db")
			s := openTest(t, path, opts)
			req := message(wire.Call, "/jobs", 1)
			seal, check := requestRef(t, wire.Seal, req), requestRef(t, wire.Check, req)
			if grouped {
				for _, reply := range queueWrites(t, s, nil, seal, check) {
					if reply.Code != wire.Unavailable {
						t.Fatalf("unexpected result on clock rollback: %s", reply.Code)
					}
				}
			} else {
				expect(t, s, alice, check, wire.Unseen)
				expect(t, s, alice, seal, wire.Unavailable)
			}
			// 回拨期间不能受理旧请求。再次重启也不能用尚未初始化的内存水位覆盖持久值。
			for range 2 {
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				s = openTest(t, path, opts)
				expect(t, s, alice, req, wire.Unavailable)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			opts.Now = func() time.Time { return time.UnixMilli(high) }
			s = openTest(t, path, opts)
			expect(t, s, alice, check, wire.Unseen)
			expect(t, s, alice, req, wire.Expired)
			expect(t, s, alice, message(wire.Read, "/jobs/1", 0), wire.Missing)
		})
	}
}
