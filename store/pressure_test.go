package store

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
	bolt "go.etcd.io/bbolt"
)

// 在真实磁盘上持续提交固定大小写入，再仅推进 Store 测试时钟，测量到期积压。
// go test ./store -run '^$' -bench '^BenchmarkReceiptBacklog$' -benchtime=32768x -timeout=10m
func BenchmarkReceiptBacklog(b *testing.B) {
	path := filepath.Join(b.TempDir(), "pressure.db")
	opts := defaults()
	opts.GroupCommit = true
	opts.MaxReceiptsPerPrincipal = uint64(b.N)
	now := int64(base)
	opts.Now = func() time.Time { return time.UnixMilli(now) }
	db, err := Open(path, opts)
	if err != nil {
		b.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			b.Error(err)
		}
	}()
	put := func(n uint64) wire.Message {
		req := message(wire.Put, "/pressure", n)
		req.Fields[wire.Format] = []byte{1}
		req.Body = make([]byte, 1024)
		binary.BigEndian.PutUint64(req.Body, n)
		return req
	}
	var index atomic.Uint64
	var wg sync.WaitGroup
	b.ResetTimer()
	for range 8 {
		wg.Go(func() {
			for {
				n := index.Add(1)
				if n > uint64(b.N) {
					return
				}
				req := put(n)
				if got := db.Handle(alice, req); got.Code != wire.Stored {
					b.Errorf("write %d: %v", n, got.Code)
					return
				}
			}
		})
	}
	wg.Wait()
	b.StopTimer()
	fi, err := os.Stat(path)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportMetric(float64(fi.Size()), "db-bytes")
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "puts/s")
	check := requestRef(b, wire.Check, put(1))
	now += keepMS
	start := time.Now()
	for i := 0; i < b.N; i += gcBatch {
		if got := db.Handle(alice, check); got.Code != wire.Expired {
			b.Fatal(got.Code)
		}
	}
	elapsed := time.Since(start)
	b.ReportMetric(float64(b.N)/elapsed.Seconds(), "expired/s")
	b.ReportMetric(float64(elapsed.Milliseconds()), "drain-ms")
	if err := db.db.View(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{receipts, receiptUsage} {
			if k, _ := tx.Bucket(name).Cursor().First(); k != nil {
				b.Errorf("remaining key in %s", name)
			}
		}
		return nil
	}); err != nil {
		b.Fatal(err)
	}
}
