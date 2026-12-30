package tern

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
)

// 只使用测试套件创建的回环服务和临时数据库，不接受外部地址。
var runPerformance = flag.Bool("tern-perf", false, "run the local, disk-backed QUIC performance matrix")
var perfGroupCommit = flag.Bool("tern-perf-group", false, "enable synchronous server group commit in TestPerformance")
var perfJournalDelay = flag.Duration("tern-perf-delay", 0, "override concurrent journal batch delay for the journal workload")

type workload struct {
	name                 string
	workers, size, count int
}

// TestPerformance 以固定并发、固定完成数测量闭环吞吐和逐请求延迟。
// go test -v -run '^TestPerformance$' -count=3 -timeout=10m . -args -tern-perf
func TestPerformance(t *testing.T) {
	if !*runPerformance {
		t.Skip("opt in with -args -tern-perf")
	}
	t.Logf("%s %s/%s GOMAXPROCS=%d group=%t journalDelayOverride=%s", runtime.Version(), runtime.GOOS, runtime.GOARCH, runtime.GOMAXPROCS(0), *perfGroupCommit, *perfJournalDelay)
	for _, w := range []workload{
		{"read", 1, 1024, 5000},
		{"read", 8, 1024, 12000},
		{"read", 32, 1024, 12000},
		{"redial", 1, 1024, 300},
		{"put", 1, 1024, 600},
		{"put", 8, 1024, 600},
		{"journal", 1, 1024, 400},
		{"journal", 8, 1024, 400},
		{"invoke", 1, 1024, 400},
		{"invoke", 8, 1024, 400},
		{"replay", 1, 1024, 5000},
		{"replay", 8, 1024, 12000},
		{"check", 1, 1024, 600},
		{"read", 1, 1 << 20, 128},
	} {
		t.Run(fmt.Sprintf("%s/%dB/c%d", w.name, w.size, w.workers), func(t *testing.T) {
			op := w.operation(t)
			warm := min(w.count/10, 64)
			for i := 0; i < warm; i++ {
				if err := op(); err != nil {
					t.Fatalf("warmup %d: %v", i, err)
				}
			}
			samples := make([]time.Duration, w.count)
			now := performanceClock()
			failures := make(chan error, w.count)
			start := make(chan struct{})
			var ready, done sync.WaitGroup
			ready.Add(w.workers)
			for worker := range w.workers {
				done.Go(func() {
					ready.Done()
					<-start
					for i := worker; i < w.count; i += w.workers {
						begin := now()
						err := op()
						samples[i] = now() - begin
						if err != nil {
							failures <- err
						}
					}
				})
			}
			ready.Wait()
			begin := now()
			close(start)
			done.Wait()
			elapsed := now() - begin
			if n := len(failures); n > 0 {
				t.Fatalf("%d/%d errors, first: %v", n, w.count, <-failures)
			}
			slices.Sort(samples)
			if samples[0] <= 0 {
				t.Fatal("invalid sample: insufficient timer resolution")
			}
			// 最近秩，取第 ceil(N*p/100) 个样本。
			percentile := func(p int) float64 { return float64(samples[(p*len(samples)+99)/100-1]) / float64(time.Millisecond) }
			t.Logf("PERF,%s,%d,%d,%d,%.6f,%.3f,%.6f,%.6f,%.6f", w.name, w.size, w.workers, w.count, elapsed.Seconds(),
				float64(w.count)/elapsed.Seconds(), percentile(50), percentile(95), percentile(99))
		})
	}
}

func (w workload) operation(t *testing.T) func() error {
	t.Helper()
	n := lab(t)
	n.groupCommit = *perfGroupCommit
	n.start(t, nil)
	c := n.client(t)
	const path = "/bench"
	body := bytes.Repeat([]byte{0xa5}, w.size)
	initial := write(t, wire.Put, path, 1, body, nil)
	stored, err := c.RoundTrip(n.ctx, initial)
	expect(t, stored, err, wire.Stored)
	version := stored.Fields[wire.Version]
	read := func(ctx context.Context, cl *Client) error {
		r, err := cl.Read(ctx, path)
		if err != nil {
			return err
		}
		if r.Code != wire.Value || !bytes.Equal(r.Fields[wire.Version], version) ||
			!bytes.Equal(r.Fields[wire.Format], []byte{1}) || !bytes.Equal(r.Body, body) {
			return fmt.Errorf("unexpected READ response: %s (%d bytes)", r.Code, len(r.Body))
		}
		return nil
	}
	switch w.name {
	case "read":
		return func() error { return read(n.ctx, c) }
	case "redial":
		return func() error {
			cl, err := Dial(n.ctx, n.addr, n.tls)
			if err != nil {
				return err
			}
			err = read(n.ctx, cl)
			closeErr := cl.Close()
			if err != nil {
				return err
			}
			return closeErr
		}
	case "check":
		ref, err := Reference(initial, wire.Check)
		if err != nil {
			t.Fatal(err)
		}
		return func() error {
			r, e := c.RoundTrip(n.ctx, ref)
			if e != nil {
				return e
			}
			if r.Code != wire.Stored || !bytes.Equal(r.Fields[wire.Version], version) {
				return fmt.Errorf("wrong receipt: %s", r.Code)
			}
			return nil
		}
	case "invoke", "replay":
		j := n.journal(t)
		// 同样大小的合法 JSON，区别只在于每次是否使用新的步骤键。
		body = append([]byte(`{"input":"`), bytes.Repeat([]byte("x"), w.size-12)...)
		body = append(body, '"', '}')
		var step atomic.Uint64
		seen := make([]atomic.Bool, w.count+min(w.count/10, 64)+1)
		return func() error {
			req, err := NewWrite(wire.Call, "/jobs", 3, body, nil)
			if err != nil {
				return err
			}
			key := "run/step"
			if w.name == "invoke" {
				key += strconv.FormatUint(step.Add(1), 10)
			}
			id, res, err := j.Invoke(n.ctx, c, key, req)
			if err != nil {
				return err
			}
			var reply struct{ Job int }
			if id == "" || res.Code != wire.Result || json.Unmarshal(res.Body, &reply) != nil ||
				reply.Job < 1 || reply.Job >= len(seen) {
				return fmt.Errorf("invalid task receipt: %s", res.Code)
			}
			if w.name == "replay" {
				if reply.Job != 1 {
					return fmt.Errorf("replay created job %d", reply.Job)
				}
			} else if seen[reply.Job].Swap(true) {
				return fmt.Errorf("duplicate job %d", reply.Job)
			}
			return nil
		}
	case "journal", "put":
		var j *Journal
		if w.name == "journal" {
			j = n.journalWithOptions(t, JournalOptions{MaxBatchDelay: *perfJournalDelay})
		}
		return func() error {
			// 每次生成全新操作号，避免把去重回放计作新提交。
			req, err := NewWrite(wire.Put, path, 1, body, nil)
			if err != nil {
				return err
			}
			var res wire.Message
			if j == nil {
				res, err = c.RoundTrip(n.ctx, req)
			} else {
				id, e := j.Prepare(c, req)
				if e != nil {
					return e
				}
				res, err = j.Send(n.ctx, c, id)
			}
			if err != nil {
				return err
			}
			if res.Code != wire.Stored || len(res.Fields[wire.Version]) != 16 {
				return fmt.Errorf("unexpected write response: %s", res.Code)
			}
			return nil
		}
	default:
		t.Fatalf("unknown workload: %s", w.name)
		return nil
	}
}
