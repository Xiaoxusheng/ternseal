// Package takeover 在两个真实 QUIC 入口上验证同一操作号，并支持跨主机离线接管演练。
package takeover

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	tern "github.com/Xiaoxusheng/ternseal"
	"github.com/Xiaoxusheng/ternseal/internal/localpki"
	"github.com/Xiaoxusheng/ternseal/store"
	"github.com/Xiaoxusheng/ternseal/wire"
)

var (
	phase = flag.String("phase", "", "before, after or recover")
	work  = flag.String("work", "", "dedicated test directory")
)

const service = "takeover.test"

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func save(t *testing.T, path string, data []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	must(t, err)
	_, err = f.Write(data)
	must(t, errors.Join(err, f.Sync(), f.Close()))
}

func endpoint(t *testing.T, db *store.Store, certs, name string) (*tern.Client, context.Context) {
	t.Helper()
	cfg, err := localpki.Server(certs)
	must(t, err)
	listener, err := tern.Listen("127.0.0.1:0", name, cfg, func(_ context.Context, p *x509.Certificate, m wire.Message) wire.Message {
		return db.Handle(store.Identity{Tenant: "trial", Principal: p.DNSNames[0]}, m)
	})
	must(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	done := make(chan error, 1)
	go func() { done <- listener.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	tls, err := localpki.Client(certs)
	must(t, err)
	tls.ServerName = name
	c, err := tern.Dial(ctx, listener.Addr().String(), tls)
	must(t, err)
	t.Cleanup(func() { c.Close() })
	return c, ctx
}

func encode(t *testing.T, m wire.Message) []byte {
	t.Helper()
	b, err := wire.Encode(m)
	must(t, err)
	return b
}

func runNode(t *testing.T) {
	dir := *work
	if dir == "" {
		t.Fatal("missing -work")
	}
	const left, right = "alpha.tern.test", "beta.tern.test"
	pki := t.TempDir()
	must(t, localpki.GenerateAliases(pki, left, right))
	path := filepath.Join(dir, "node.db")
	mirror := filepath.Join(dir, "mirror.db")
	input := filepath.Join(dir, "input.bin")
	output := filepath.Join(dir, "output.bin")
	o := store.Options{Service: service, GroupCommit: true, Authorize: func(id store.Identity, _ wire.Message) bool {
		return id.Tenant == "trial" && id.Principal == localpki.ClientName
	}}
	if *phase == "recover" {
		must(t, store.RestoreMirror(mirror, path, service))
		raw, err := os.ReadFile(input)
		must(t, err)
		req, err := wire.Decode(raw)
		must(t, err)
		original, err := os.ReadFile(output)
		must(t, err)
		o.MirrorPath = mirror
		db, err := store.Open(path, o)
		must(t, err)
		t.Cleanup(func() {
			if err := db.Close(); err != nil {
				t.Error(err)
			}
		})
		c, ctx := endpoint(t, db, pki, right)
		check, err := tern.Reference(req, wire.Check)
		must(t, err)
		receipt, err := c.RoundTrip(ctx, check)
		must(t, err)
		first, err := c.Read(ctx, "/jobs/1")
		must(t, err)
		if bytes.Equal(original, []byte("before")) {
			if receipt.Code != wire.Unseen || first.Code != wire.Missing {
				t.Fatal("unexpected partial commit")
			}
		} else if receipt.Code != wire.Result || first.Code != wire.Value || !bytes.Equal(original, encode(t, receipt)) {
			t.Fatal("receipt or task changed")
		}
		replay, err := c.RoundTrip(ctx, req)
		must(t, err)
		again, err := c.RoundTrip(ctx, check)
		must(t, err)
		first, err = c.Read(ctx, "/jobs/1")
		must(t, err)
		second, err := c.Read(ctx, "/jobs/2")
		must(t, err)
		if replay.Code != wire.Result || !bytes.Equal(encode(t, replay), encode(t, again)) || first.Code != wire.Value || second.Code != wire.Missing {
			t.Fatal("expected exactly one job and matching receipt")
		}
		t.Logf("initial CHECK=%v replay=%v jobs/1=%v jobs/2=%v", receipt.Code, replay.Code, first.Code, second.Code)
		return
	}

	if *phase != "before" && *phase != "after" {
		t.Fatal("unknown -phase")
	}
	must(t, os.Mkdir(dir, 0700))
	req, err := tern.NewWrite(wire.Call, "/jobs", 3, []byte(`{"kind":"takeover"}`), nil)
	must(t, err)
	save(t, input, encode(t, req))
	db, err := store.Open(path, o)
	must(t, err)
	must(t, db.Close())
	must(t, store.EnableMirror(path, mirror, service))
	o.MirrorPath = mirror
	calls := 0
	o.Now = func() time.Time {
		calls++
		if *phase == "before" && calls == 2 {
			os.Exit(71)
		}
		return time.Now()
	}
	if *phase == "before" {
		save(t, output, []byte("before"))
	}
	db, err = store.Open(path, o)
	must(t, err)
	a, ca := endpoint(t, db, pki, left)
	b, cb := endpoint(t, db, pki, right)
	var result [2]wire.Message
	var errs [2]error
	var wg sync.WaitGroup
	wg.Go(func() { result[0], errs[0] = a.RoundTrip(ca, req) })
	wg.Go(func() { result[1], errs[1] = b.RoundTrip(cb, req) })
	wg.Wait()
	must(t, errors.Join(errs[0], errs[1]))
	raw := encode(t, result[0])
	if result[0].Code != wire.Result || !bytes.Equal(raw, encode(t, result[1])) {
		t.Fatal("different alias results")
	}
	save(t, output, raw)
	os.Exit(72)
}

func TestAliasTakeover(t *testing.T) {
	if *phase != "" {
		runNode(t)
		return
	}
	for _, test := range []struct {
		phase string
		exit  int
	}{{"before", 71}, {"after", 72}} {
		t.Run(test.phase, func(t *testing.T) {
			root := t.TempDir()
			nodeA := filepath.Join(root, "A")
			nodeB := filepath.Join(root, "B")
			must(t, os.Mkdir(nodeB, 0700))
			run := func(phase, dir string) ([]byte, error) {
				cmd := exec.Command(os.Args[0], "-test.run=^TestAliasTakeover$", "-test.v", "-phase", phase, "-work", dir)
				cmd.Env = append(os.Environ(), "TMPDIR="+root, "TMP="+root, "TEMP="+root)
				return cmd.CombinedOutput()
			}
			out, err := run(test.phase, nodeA)
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != test.exit {
				t.Fatalf("node A: %v %s", err, out)
			}
			for _, file := range []string{"input.bin", "output.bin", "mirror.db"} {
				data, err := os.ReadFile(filepath.Join(nodeA, file))
				must(t, err)
				save(t, filepath.Join(nodeB, file), data)
			}
			out, err = run("recover", nodeB)
			if err != nil {
				t.Fatalf("node B: %v %s", err, out)
			}
			t.Logf("%s", out)
		})
	}
}
