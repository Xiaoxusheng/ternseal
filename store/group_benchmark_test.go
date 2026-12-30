package store

import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Xiaoxusheng/ternseal/wire"
	bolt "go.etcd.io/bbolt"
)

func lastCommit(t testing.TB, s *Store) int {
	t.Helper()
	var id int
	if err := s.db.View(func(tx *bolt.Tx) error {
		id = tx.ID()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

// 仅测 Store.Handle。每次使用独立操作号，校验全部版本号，不计网络与客户端落盘。
func BenchmarkGroupCommit(b *testing.B) {
	for _, workers := range []int{1, 8} {
		for _, group := range []bool{false, true} {
			b.Run(fmt.Sprintf("c%d/group=%t", workers, group), func(b *testing.B) {
				opts := defaults()
				opts.GroupCommit = group
				db, err := Open(filepath.Join(b.TempDir(), "store.db"), opts)
				if err != nil {
					b.Fatal(err)
				}
				defer db.Close()
				start := lastCommit(b, db)
				versions := make([]uint64, b.N)
				var wg sync.WaitGroup
				b.ResetTimer()
				for i := range workers {
					wg.Go(func() {
						req := message(wire.Put, "/bench", 1)
						req.Body = make([]byte, 1024)
						req.Fields[wire.Format][0] = 1
						for n := i; n < b.N; n += workers {
							binary.BigEndian.PutUint64(req.Fields[wire.Op][16:], uint64(n+1))
							res := db.Handle(alice, req)
							if res.Code != wire.Stored || len(res.Fields[wire.Version]) != 16 {
								b.Errorf("request %d: %s", n, res.Code)
								return
							}
							versions[n] = binary.BigEndian.Uint64(res.Fields[wire.Version][8:])
						}
					})
				}
				wg.Wait()
				b.StopTimer()
				seen := make([]bool, b.N+1)
				for _, v := range versions {
					if v == 0 || v > uint64(b.N) || seen[v] {
						b.Fatal("missing or duplicate version", v)
					}
					seen[v] = true
				}
				b.ReportMetric(float64(lastCommit(b, db)-start)/float64(b.N), "tx/op")
				b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "ops/s")
			})
		}
	}
}
