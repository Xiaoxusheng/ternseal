package tern

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"os/exec"
	"sync"
	"testing"

	"github.com/Xiaoxusheng/ternseal/internal/localpki"
	"github.com/Xiaoxusheng/ternseal/wire"
)

// 杀掉仍在等待响应的独立客户端，不给它执行 defer、保存返回值或关闭日志的机会。
func TestClientCrashAfterCommit(t *testing.T) {
	const step = "backup-17/register"
	if addr := os.Getenv("TERN_TEST_CRASH_ADDR"); addr != "" {
		target, err := netip.ParseAddrPort(addr)
		if err != nil || !target.Addr().IsLoopback() {
			t.Fatal("expected a loopback test server")
		}
		cfg, err := localpki.Client(".")
		if err != nil {
			t.Fatal(err)
		}
		c, err := Dial(t.Context(), addr, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		j, err := OpenJournal("client.db")
		if err != nil {
			t.Fatal(err)
		}
		defer j.Close()
		_, _, err = j.Invoke(t.Context(), c, step, job(t))
		t.Fatalf("client unexpectedly returned: %v", err)
	}

	n := lab(t)
	type receipt struct {
		id string
		m  wire.Message
	}
	committed := make(chan receipt, 1)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	stop := n.start(t, func(ctx context.Context, req, m wire.Message) wire.Message {
		if req.Code == wire.Call {
			select {
			case committed <- receipt{ticket(req), m}:
			case <-ctx.Done():
			}
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
		return m
	})
	defer unblock()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(n.ctx, bin, "-test.run=^TestClientCrashAfterCommit$")
	cmd.Dir = n.dir
	cmd.Env = append(os.Environ(), "TERN_TEST_CRASH_ADDR="+n.addr)
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var original receipt
	select {
	case original = <-committed:
	case err := <-done:
		t.Fatalf("client terminated before commit: %v %s", err, log.String())
	}
	killErr := cmd.Process.Kill()
	if err := <-done; err == nil || killErr != nil {
		t.Fatalf("client crash failed: %v %v %s", killErr, err, log.String())
	}
	unblock()
	stop()
	expect(t, original.m, nil, wire.Result)
	n.start(t, nil)
	c, j := n.client(t), n.journal(t)
	items, err := j.List()
	if err != nil || len(items) != 1 || items[0].State != "PENDING" || items[0].Ticket != original.id {
		t.Fatal("lost pending ticket", items, err)
	}
	id, got, err := j.Invoke(n.ctx, c, step, job(t))
	expect(t, got, err, wire.Result)
	if id != original.id || !bytes.Equal(got.Body, original.m.Body) || string(got.Body) != "{\"job\":1}" {
		t.Fatal("new ticket or changed receipt after client crash")
	}
	m, err := c.Read(n.ctx, "/jobs/2")
	expect(t, m, err, wire.Missing)
	t.Log("client killed after commit, journal reopened PENDING, same ticket recovered job 1")
}
