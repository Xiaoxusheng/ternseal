// Command compare 在单机回环上比较同一业务经三种传输执行的耗时。
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	tern "github.com/Xiaoxusheng/ternseal"
	"github.com/Xiaoxusheng/ternseal/internal/localpki"
	"github.com/Xiaoxusheng/ternseal/store"
	"github.com/Xiaoxusheng/ternseal/wire"
)

type options struct {
	rounds, reads, writes int
	group                 bool
	journalDelay          time.Duration
}

func main() {
	var o options
	flag.IntVar(&o.rounds, "rounds", 3, "rounds, rotating transport order")
	flag.IntVar(&o.reads, "reads", 5000, "timed reads per case")
	flag.IntVar(&o.writes, "writes", 400, "timed synchronous writes per case")
	flag.BoolVar(&o.group, "group", false, "enable store group commit on all three transports")
	flag.DurationVar(&o.journalDelay, "journal", 0, "client journal batch delay, e.g. 1ms (PUT only, requires -tags terncompare)")
	flag.Parse()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	fmt.Fprintf(os.Stderr, "%s %s/%s GOMAXPROCS=%d\n", runtime.Version(), runtime.GOOS, runtime.GOARCH, runtime.GOMAXPROCS(0))
	err := run(ctx, o, os.Stdout)
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

const target = "/bench"

var payload = bytes.Repeat([]byte{0xa5}, 1024)

func run(ctx context.Context, o options, output io.Writer) (err error) {
	if o.rounds < 1 || o.writes < 8 || o.journalDelay < 0 || (o.journalDelay == 0 && o.reads < 8) {
		return errors.New("require rounds >= 1, active operation counts >= 8 and a nonnegative journal delay")
	}
	root, err := os.MkdirTemp("", "tern-compare-*")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(root)) }()
	if err := localpki.Generate(root); err != nil {
		return err
	}
	header := "round,protocol,group,method,bytes,workers,success,seconds,rps,p50_ms,p95_ms,p99_ms,handshakes"
	methods := []wire.Code{wire.Read, wire.Put}
	suffix := ""
	if o.journalDelay > 0 {
		methods = []wire.Code{wire.Put}
		header += ",journal_delay_ns"
		suffix = fmt.Sprintf(",%d", o.journalDelay.Nanoseconds())
	}
	if _, err = fmt.Fprintln(output, header); err != nil {
		return err
	}
	protocols := []string{"tern", "http2", "grpc"}
	for round := 1; round <= o.rounds; round++ {
		for _, workers := range []int{1, 8} {
			for _, method := range methods {
				n := o.reads
				if method == wire.Put {
					n = o.writes
				}
				for i := range protocols {
					protocol := protocols[(i+round-1)%len(protocols)]
					start := fmt.Sprintf("%d,%s,%t,%s,%d,%d", round, protocol, o.group, method, len(payload), workers)
					res, err := measure(ctx, root, protocol, o, method, workers, n)
					if err != nil {
						return fmt.Errorf("%s: %w", start, err)
					}
					if _, err = fmt.Fprintf(output, "%s,%d,%.6f,%.3f,%.6f,%.6f,%.6f,%d%s\n", start, n,
						res.elapsed.Seconds(), float64(n)/res.elapsed.Seconds(), res.p50, res.p95, res.p99, res.handshakes, suffix); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

type result struct {
	elapsed       time.Duration
	p50, p95, p99 float64
	handshakes    int32
}

type submit func(context.Context, wire.Message) (string, wire.Message, error)

func measure(ctx context.Context, root, protocol string, o options, method wire.Code, workers, n int) (r result, err error) {
	s, err := localpki.Server(root)
	if err != nil {
		return r, err
	}
	c, err := localpki.Client(root)
	if err != nil {
		return r, err
	}
	handshakes := expectHandshake(c)
	// 每场独立建库。三种传输共用相同授权与持久化配置。
	id := store.Identity{Tenant: "bench", Principal: localpki.ClientName}
	name := filepath.Join(root, "store.db")
	db, err := store.Open(name, store.Options{
		Service: "bench", GroupCommit: o.group,
		Authorize: func(actual store.Identity, _ wire.Message) bool { return actual == id },
	})
	if err != nil {
		return r, err
	}
	defer func() { err = errors.Join(err, db.Close(), os.Remove(name)) }()
	var handled atomic.Int64
	client, err := connect(ctx, protocol, s, c, func(_ context.Context, cert *x509.Certificate, req wire.Message) wire.Message {
		if len(cert.DNSNames) != 1 || cert.DNSNames[0] != id.Principal {
			return wire.Message{Code: wire.Denied}
		}
		handled.Add(1)
		return db.Handle(id, req)
	})
	if err != nil {
		return r, err
	}
	defer func() { err = errors.Join(err, client.close()) }()
	return measureSession(ctx, root, o, method, workers, n, client, &handled, handshakes, scopeFor(protocol, s.Certificates[0].Certificate[0], c))
}

func expectHandshake(c *tls.Config) *atomic.Int32 {
	var handshakes atomic.Int32
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.Version != tls.VersionTLS13 || cs.DidResume || len(cs.VerifiedChains) == 0 || handshakes.Add(1) != 1 {
			return errors.New("expected one verified TLS 1.3 connection")
		}
		return nil
	}
	return &handshakes
}

func scopeFor(protocol string, serverCert []byte, c *tls.Config) [32]byte {
	return sha256.Sum256(fmt.Appendf(nil, "bench/%s/%x/%x", protocol, sha256.Sum256(serverCert), sha256.Sum256(c.Certificates[0].Certificate[0])))
}

// 同机与跨机复用计时、写入、回执核验和本地日志重开流程。
// 跨机时 handled 由服务端在该场结束时独立核对。
func measureSession(ctx context.Context, root string, o options, method wire.Code, workers, n int, client session, handled *atomic.Int64, handshakes *atomic.Int32, scope [32]byte) (r result, err error) {
	// 预置同一热资源并完成握手。每个 PUT 都用独立操作号。
	seed, err := tern.NewWrite(wire.Put, target, 1, payload, nil)
	if err != nil {
		return r, err
	}
	initial, err := client.call(ctx, seed)
	if err != nil {
		return r, err
	}
	if initial.Code != wire.Stored || len(initial.Fields[wire.Version]) != 16 {
		return r, fmt.Errorf("seed PUT returned %s", initial.Code)
	}
	warm := min(n/10, 64)
	versions := make([][16]byte, n+warm)
	var first wire.Message
	var journal *tern.Journal
	var write submit
	var tickets []string
	journalPath := filepath.Join(root, "client.db")
	if o.journalDelay > 0 {
		journal, err = tern.OpenJournalWithOptions(journalPath, tern.JournalOptions{MaxBatchDelay: o.journalDelay})
		if err != nil {
			return r, err
		}
		defer func() {
			if journal != nil {
				err = errors.Join(err, journal.Close())
			}
			err = errors.Join(err, os.Remove(journalPath))
		}()
		write, err = journalWriter(journal, scope, client.call)
		if err != nil {
			return r, err
		}
		tickets = make([]string, len(versions))
	}
	op := func(ctx context.Context, i int) error {
		if method == wire.Read {
			return read(ctx, client.call, initial.Fields[wire.Version])
		}
		req, err := tern.NewWrite(wire.Put, target, 1, payload, nil)
		if err != nil {
			return err
		}
		var res wire.Message
		if write == nil {
			res, err = client.call(ctx, req)
		} else {
			tickets[i], res, err = write(ctx, req)
		}
		if err != nil {
			return err
		}
		if res.Code != wire.Stored || len(res.Fields[wire.Version]) != 16 {
			return fmt.Errorf("bad PUT response %s", res.Code)
		}
		versions[i] = [16]byte(res.Fields[wire.Version])
		if i == warm {
			first = req
		}
		return nil
	}
	for i := range warm {
		if err := op(ctx, i); err != nil {
			return r, fmt.Errorf("warmup: %w", err)
		}
	}
	r, err = timed(ctx, workers, n, warm, op)
	if err != nil {
		return r, err
	}
	if handled != nil && handled.Load() != int64(1+warm+n) {
		return r, errors.New("unexpected request count")
	}
	if method == wire.Put {
		// 停表后再核对没有重复版本，并通过 CHECK 验证第一笔正式写入的原回执。
		seen := map[[16]byte]bool{[16]byte(initial.Fields[wire.Version]): true}
		for _, v := range versions {
			if v == [16]byte{} || seen[v] {
				return r, errors.New("empty or repeated version")
			}
			seen[v] = true
		}
		if journal != nil {
			// 关闭并重开客户端日志，逐张票号核对落盘的终态和对应版本。
			err = journal.Close()
			journal = nil
			if err != nil {
				return r, err
			}
			journal, err = tern.OpenJournal(journalPath)
			if err != nil {
				return r, err
			}
			for i, ticket := range tickets {
				m, ok, err := journal.Result(ticket)
				if err != nil {
					return r, fmt.Errorf("journal entry %d: %w", i, err)
				}
				if !ok || m.Code != wire.Stored || !bytes.Equal(m.Fields[wire.Version], versions[i][:]) {
					return r, fmt.Errorf("missing or incorrect persisted receipt at %d", i)
				}
			}
		}
		ref, err := tern.Reference(first, wire.Check)
		if err != nil {
			return r, err
		}
		receipt, err := client.call(ctx, ref)
		if err != nil {
			return r, err
		}
		if receipt.Code != wire.Stored || !bytes.Equal(receipt.Fields[wire.Version], versions[warm][:]) {
			return r, errors.New("receipt changed")
		}
		if err := read(ctx, client.call, nil); err != nil {
			return r, err
		}
	}
	if r.handshakes = handshakes.Load(); r.handshakes != 1 {
		return r, errors.New("not exactly one TLS handshake")
	}
	return r, nil
}

func read(ctx context.Context, call exchange, version []byte) error {
	res, err := call(ctx, wire.Message{Code: wire.Read, Fields: map[byte][]byte{wire.Target: []byte(target)}})
	if err != nil {
		return err
	}
	if res.Code != wire.Value || !bytes.Equal(res.Fields[wire.Format], []byte{1}) ||
		(version != nil && !bytes.Equal(version, res.Fields[wire.Version])) || !bytes.Equal(payload, res.Body) {
		return fmt.Errorf("bad READ response %s", res.Code)
	}
	return nil
}

// 固定并发闭环。所有工作协程就绪后同时放行，任何一次失败取消整场。
func timed(ctx context.Context, workers, n, warm int, op func(context.Context, int) error) (result, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	latency := make([]time.Duration, n)
	now := clock()
	start := make(chan struct{})
	var ready, done sync.WaitGroup
	ready.Add(workers)
	for worker := range workers {
		done.Go(func() {
			ready.Done()
			<-start
			for i := worker; i < n; i += workers {
				begin := now()
				err := op(ctx, i+warm)
				latency[i] = now() - begin
				if err != nil {
					cancel(err)
					return
				}
			}
		})
	}
	ready.Wait()
	begin := now()
	close(start)
	done.Wait()
	elapsed := now() - begin
	if err := context.Cause(ctx); err != nil {
		return result{}, err
	}
	slices.Sort(latency)
	if latency[0] <= 0 || elapsed <= 0 {
		return result{}, errors.New("insufficient timer resolution")
	}
	percentile := func(p int) float64 {
		return float64(latency[(p*n+99)/100-1]) / float64(time.Millisecond)
	}
	return result{elapsed: elapsed, p50: percentile(50), p95: percentile(95), p99: percentile(99)}, nil
}
