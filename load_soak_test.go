package tern

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
	bolt "go.etcd.io/bbolt"
)

var (
	loadDuration = flag.Duration("tern-load-soak", 0, "opt in to sustained mixed loopback traffic, e.g. 30m")
	loadWorkers  = flag.Int("tern-load-workers", 32, "concurrent lanes on one QUIC connection (1..32)")
	loadBudget   = flag.Int64("tern-load-max-mib", 0, "stop with an error when both test databases reach this total MiB (sampled every second, 0 disables)")
)

// 固定内存的延迟直方图。按 100 微秒向上取整，超过 2 秒的长尾用实际最大值作为上界。
type loadLatency struct {
	bins  [20001]atomic.Uint64
	maxUS atomic.Int64
}

func (h *loadLatency) add(start time.Time) {
	us := max(int64(1), (time.Since(start).Nanoseconds()+999)/1000)
	h.bins[min((us-1)/100, int64(len(h.bins)-1))].Add(1)
	for old := h.maxUS.Load(); us > old; old = h.maxUS.Load() {
		if h.maxUS.CompareAndSwap(old, us) {
			break
		}
	}
}

func (h *loadLatency) report(t *testing.T, method string, count uint64) {
	t.Helper()
	var seen uint64
	var pct [3]int64
	for i := range h.bins {
		seen += h.bins[i].Load()
		for k, p := range []uint64{50, 95, 99} {
			if pct[k] == 0 && seen >= (count*p+99)/100 {
				pct[k] = int64(i+1) * 100
				if i == len(h.bins)-1 {
					pct[k] = h.maxUS.Load()
				}
			}
		}
	}
	if seen != count {
		t.Fatalf("%s samples=%d, expected %d", method, seen, count)
	}
	t.Logf("LOAD method=%s samples=%d p50_le_us=%d p95_le_us=%d p99_le_us=%d max_us=%d", method, seen, pct[0], pct[1], pct[2], h.maxUS.Load())
}

type loadTotals struct {
	put, check, replay, read loadLatency
	cycles                   atomic.Uint64
}

type loadLane struct {
	path    string
	round   uint64
	last    wire.Message
	id      string
	version []byte
}

func (l *loadLane) read(ctx context.Context, c *Client) error {
	res, err := c.Read(ctx, l.path)
	if err != nil || res.Code != wire.Value || !bytes.Equal(res.Body, l.last.Body) || !bytes.Equal(res.Fields[wire.Version], l.version) {
		return fmt.Errorf("READ %s: invalid value or version, err=%v", res.Code, err)
	}
	return nil
}

func (l *loadLane) cycle(ctx context.Context, c *Client, j *Journal, totals *loadTotals) error {
	start := time.Now()
	body := []byte(fmt.Sprintf("%01024d", l.round+1))
	req, err := NewWrite(wire.Put, l.path, 1, body, l.version)
	if err != nil {
		return err
	}
	id, err := j.Prepare(c, req)
	if err != nil {
		return err
	}
	saved, err := j.Send(ctx, c, id)
	version := saved.Fields[wire.Version]
	if err != nil || saved.Code != wire.Stored || len(version) != 16 || bytes.Equal(version, l.version) {
		return fmt.Errorf("PUT %s: missing or reused version, err=%v", saved.Code, err)
	}
	totals.put.add(start)

	// 从第二轮起，每次检查和重放被覆盖的旧写入，随后读取新值证明没有倒退。
	old := *l
	l.round++
	l.id, l.last, l.version = id, req, version
	if old.round == 0 {
		old = *l
	}
	start = time.Now()
	historical, err := j.Check(ctx, c, old.id)
	if err != nil || historical.Code != wire.Stored || !bytes.Equal(historical.Fields[wire.Version], old.version) {
		return fmt.Errorf("CHECK %s: wrong receipt, err=%v", historical.Code, err)
	}
	totals.check.add(start)
	start = time.Now()
	again, err := c.RoundTrip(ctx, old.last)
	if err != nil || again.Code != wire.Stored || !bytes.Equal(again.Fields[wire.Version], old.version) {
		return fmt.Errorf("replay %s: wrong receipt, err=%v", again.Code, err)
	}
	totals.replay.add(start)
	start = time.Now()
	if err := l.read(ctx, c); err != nil {
		return err
	}
	totals.read.add(start)
	totals.cycles.Add(1)
	return nil
}

// 关闭并重开双端数据库后，流式核对所有本地终态，再向服务端复核各路径最新的值和回执。
func loadAudit(t *testing.T, n *testNet, lanes []loadLane, want uint64, scope [32]byte) {
	t.Helper()
	j := n.journal(t)
	var count uint64
	if err := j.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(intents)
		return b.ForEach(func(k, _ []byte) error {
			e, req, err := load(b, string(k))
			if err != nil {
				return err
			}
			res, err := e.result(req)
			if err != nil || e.Scope != scope || e.Review || e.Stopping || req.Code != wire.Put || res.Code != wire.Stored {
				return fmt.Errorf("invalid journal entry at offset %d", count)
			}
			count++
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	if count != want {
		t.Fatalf("reopened journal has %d records, want %d", count, want)
	}
	// 全量审阅可能超过 QUIC 空闲超时，完成后再重新建立连接。
	n.start(t, nil)
	c := n.client(t)
	for _, l := range lanes {
		if l.round < 2 {
			t.Fatalf("insufficient duration for historical replay at %s", l.path)
		}
		v, err := j.Check(n.ctx, c, l.id)
		if err != nil || v.Code != wire.Stored || !bytes.Equal(v.Fields[wire.Version], l.version) {
			t.Fatalf("reopened CHECK %s failed at %s, err=%v", v.Code, l.path, err)
		}
		if err := l.read(n.ctx, c); err != nil {
			t.Fatal(err)
		}
	}
}

// TestLoadSoak 在测试临时目录内连续运行闭环混合读写。每个并发通道独占一个资源路径。
// go test -run '^TestLoadSoak$' -v -count=1 -timeout=45m . -args -tern-load-soak=30m -tern-load-workers=32
func TestLoadSoak(t *testing.T) {
	if *loadDuration == 0 {
		t.Skip("opt in with -args -tern-load-soak=30m and a longer test timeout")
	}
	if *loadWorkers < 1 || *loadWorkers > 32 || *loadDuration < 0 || *loadDuration > 7*24*time.Hour || *loadBudget < 0 {
		t.Fatal("invalid worker count, duration or disk budget")
	}
	n := labFor(t, *loadDuration+10*time.Minute)
	n.groupCommit = true
	stop := n.start(t, nil)
	c, j := n.client(t), n.journalWithOptions(t, JournalOptions{MaxBatchDelay: 12 * time.Millisecond})
	lanes := make([]loadLane, *loadWorkers)
	var totals loadTotals
	ctx, cancel := context.WithCancel(n.ctx)
	defer cancel()
	done := make(chan error, len(lanes))
	begin := make(chan struct{})
	var deadline time.Time
	for i := range lanes {
		l := &lanes[i]
		l.path = fmt.Sprintf("/load/%d", i)
		l.version = make([]byte, 16)
		go func() {
			<-begin
			for time.Now().Before(deadline) && ctx.Err() == nil {
				if err := l.cycle(ctx, c, j, &totals); err != nil {
					done <- fmt.Errorf("lane %d after %d writes: %w", i, l.round, err)
					return
				}
			}
			done <- ctx.Err()
		}()
	}

	var peak uint64
	var clientBytes, serverBytes int64
	sample := func() error {
		var mem runtime.MemStats
		runtime.ReadMemStats(&mem)
		peak = max(peak, mem.HeapAlloc)
		for name, dst := range map[string]*int64{"client.db": &clientBytes, "server.db": &serverBytes} {
			info, err := os.Stat(filepath.Join(n.dir, name))
			if err != nil {
				return err
			}
			*dst = info.Size()
		}
		if *loadBudget > 0 && (clientBytes+serverBytes)>>20 >= *loadBudget {
			return fmt.Errorf("load database budget reached: %d MiB", *loadBudget)
		}
		return nil
	}
	t.Logf("LOAD start duration=%s workers=%d body_bytes=1024 group=true journal_delay_ms=12 max_mib=%d", *loadDuration, len(lanes), *loadBudget)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	start := time.Now()
	deadline = start.Add(*loadDuration)
	close(begin)
	var failure error
	last := start
	for active := len(lanes); active > 0; {
		var err error
		select {
		case err = <-done:
			active--
		case <-tick.C:
			err = sample()
			if time.Since(last) >= time.Minute {
				t.Logf("LOAD progress elapsed_s=%.3f cycles=%d peak_heap_bytes=%d client_bytes=%d server_bytes=%d", time.Since(start).Seconds(), totals.cycles.Load(), peak, clientBytes, serverBytes)
				last = time.Now()
			}
		}
		if failure == nil && err != nil {
			failure = err
			cancel()
		}
	}
	elapsed := time.Since(start)
	if failure != nil {
		t.Fatal(failure)
	}
	if err := sample(); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	stop()
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	count := totals.cycles.Load()
	auditStart := time.Now()
	loadAudit(t, n, lanes, count, c.scope)
	totals.put.report(t, "put", count)
	totals.check.report(t, "check", count)
	totals.replay.report(t, "replay", count)
	totals.read.report(t, "read", count)
	t.Logf("LOAD pass elapsed_s=%.3f workers=%d cycles=%d requests=%d cycles_s=%.3f requests_s=%.3f peak_heap_bytes=%d client_bytes=%d server_bytes=%d audit_s=%.3f", elapsed.Seconds(), len(lanes), count, 4*count, float64(count)/elapsed.Seconds(), 4*float64(count)/elapsed.Seconds(), peak, clientBytes, serverBytes, time.Since(auditStart).Seconds())
}
