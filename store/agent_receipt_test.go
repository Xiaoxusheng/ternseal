package store

import (
	"bytes"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
	bolt "go.etcd.io/bbolt"
)

func TestAgentReceiptRaceAndReopen(t *testing.T) {
	call := message(wire.Call, "/jobs", 1)
	call.Body = []byte(`{"tool":"export","run":"r1","step":3}`)
	check := requestRef(t, wire.Check, call)
	seal := requestRef(t, wire.Seal, call)

	for _, first := range []wire.Message{call, seal} {
		t.Run(first.Code.String()+"_first", func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.db")
			opts := defaults()
			// 等首个写入取得事务后，再让另外两个请求通过初次授权。
			locked := make(chan struct{})
			queued := make(chan struct{}, 2)
			var once sync.Once
			opts.Authorize = func(_ Identity, req wire.Message) bool {
				if req.Code != first.Code {
					select {
					case queued <- struct{}{}:
					default:
					}
				}
				return true
			}
			opts.Now = func() time.Time {
				once.Do(func() {
					close(locked)
					timeout := time.After(5 * time.Second)
					for range 2 {
						select {
						case <-queued:
						case <-timeout:
							t.Error("competing requests did not reach authorization")
							return
						}
					}
				})
				return time.UnixMilli(base)
			}
			db := openTest(t, path, opts)
			other, want, next := seal, wire.Result, `{"job":2}`
			if first.Code == wire.Seal {
				other, want, next = call, wire.Sealed, `{"job":1}`
			}
			var wg sync.WaitGroup
			var results [3]wire.Message
			for i, req := range []wire.Message{check, other} {
				wg.Go(func() {
					<-locked
					results[i] = db.Handle(alice, req)
				})
			}
			results[2] = db.Handle(alice, first)
			once.Do(func() {
				t.Errorf("first request returned %s before entering the transaction", results[2].Code)
				close(locked)
			})
			wg.Wait()
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			db = openTest(t, path, defaults())
			// 重启后先查回执，再重送所有请求，检查终态及业务计数。
			receipt := expect(t, db, alice, check, want)
			if want == wire.Result && string(receipt.Body) != `{"job":1}` {
				t.Fatalf("wrong task receipt %s", receipt.Body)
			}
			original, err := wire.Encode(receipt)
			if err != nil {
				t.Fatal(err)
			}
			for i, got := range append(results[:], db.Handle(alice, call), db.Handle(alice, seal)) {
				raw, err := wire.Encode(got)
				if err != nil || !bytes.Equal(raw, original) {
					t.Fatalf("response %d: %x (%v), want %x", i, raw, err, original)
				}
			}
			job := message(wire.Read, "/jobs/1", 0)
			if want == wire.Sealed {
				expect(t, db, alice, job, wire.Missing)
			} else if got := expect(t, db, alice, job, wire.Value); !bytes.Equal(got.Body, call.Body) {
				t.Fatalf("task changed: %s", got.Body)
			}
			if got := expect(t, db, alice, message(wire.Call, "/jobs", 2), wire.Result); string(got.Body) != next {
				t.Fatalf("next task %s, want %s", got.Body, next)
			}
		})
	}
}

func TestAgentReceiptWriteFailureRollsBackJob(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.db")
	db := openTest(t, path, defaults())
	call := message(wire.Call, "/jobs", 1)
	check := requestRef(t, wire.Check, call)
	// 在回执键上创建同名子桶。Get 看不到值，而写入回执时 Put 必然失败。
	key := append(bytes.Clone(call.Fields[wire.Op]), resourceKey(alice, []byte(alice.Principal))...)
	if err := db.db.Update(func(tx *bolt.Tx) error {
		_, err := tx.Bucket(receipts).CreateBucket(key)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	expect(t, db, alice, call, wire.Unavailable)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = openTest(t, path, defaults())
	if err := db.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(receipts).DeleteBucket(key)
	}); err != nil {
		t.Fatal(err)
	}
	expect(t, db, alice, check, wire.Unseen)
	expect(t, db, alice, message(wire.Read, "/jobs/1", 0), wire.Missing)
	for _, req := range []wire.Message{call, check, call} {
		if got := expect(t, db, alice, req, wire.Result); string(got.Body) != `{"job":1}` {
			t.Fatalf("counter or receipt survived rollback: %s", got.Body)
		}
	}
	expect(t, db, alice, message(wire.Read, "/jobs/1", 0), wire.Value)
	expect(t, db, alice, message(wire.Read, "/jobs/2", 0), wire.Missing)
}
