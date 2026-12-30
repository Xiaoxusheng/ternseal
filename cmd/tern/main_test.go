package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Xiaoxusheng/ternseal/wire"
)

func TestDemo(t *testing.T) {
	if err := run(t.Context(), options{addr: "127.0.0.1:0"}, nil); err != nil {
		t.Fatal(err)
	}
}

func startLocalCLI(t *testing.T) (options, func(options, ...string)) {
	t.Helper()
	o := options{addr: "127.0.0.1:0", dir: t.TempDir()}
	must := func(opt options, args ...string) {
		t.Helper()
		if err := run(t.Context(), opt, args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	must(o, "init")
	if err := run(t.Context(), o, []string{"init"}); err == nil {
		t.Fatal("overwrote private state")
	}
	s, db, err := listen(o)
	if err != nil {
		t.Fatal(err)
	}
	o.addr = s.Addr().String()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	return o, must
}

func TestLocalCLI(t *testing.T) {
	o, must := startLocalCLI(t)
	ticket := func(state string) string {
		t.Helper()
		j, err := openJournal(o.dir)
		if err != nil {
			t.Fatal(err)
		}
		defer j.Close()
		items, err := j.List()
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range items {
			if it.State == state {
				return it.Ticket
			}
		}
		t.Fatalf("missing %s in %v", state, items)
		return ""
	}
	create := o
	create.match = "new"
	must(create, "put", "/hello", "你好")
	must(o, "read", "/hello")
	must(o, "delete", "/hello")
	file := o
	file.input = filepath.Join(o.dir, "body.json")
	if err := os.WriteFile(file.input, []byte("{\"n\":1}"), 0600); err != nil {
		t.Fatal(err)
	}
	must(file, "prepare", "/jobs")
	first := ticket("PENDING")
	must(o, "check", first)
	must(o, "seal", first)
	if ticket("DONE/SEALED") != first {
		t.Fatal("missing sealed intent")
	}
	must(o, "prepare", "/jobs", "{}")
	second := ticket("PENDING")
	must(o, "send", second)
	must(o, "check", second)
	must(o, "read", "/jobs/1")
	must(o, "list")
	// 不可达的服务地址仍能访问已落盘的本地回执。
	offline := o
	offline.addr = "127.0.0.1:0"
	must(offline, "result", second)
	if ticket("DONE/RESULT") != second {
		t.Fatal("missing local result")
	}
}

func TestAgentCLI(t *testing.T) {
	ctx := t.Context()
	o, must := startLocalCLI(t)
	// 每次调用都重新打开本地日志并握手，模拟 Agent 进程重启。
	const key, body = "run42.step3", `{"tool":"summarize"}`
	file := o
	file.input = filepath.Join(o.dir, "tool.json")
	if err := os.WriteFile(file.input, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	must(file, "invoke", key, "/jobs")
	must(o, "invoke", key, "/jobs", body)
	if err := run(ctx, o, []string{"invoke", key, "/jobs", "{}"}); err == nil {
		t.Fatal("same step accepted different arguments")
	}
	must(o, "prepare", "/jobs", "{}")
	j, err := openJournal(o.dir)
	if err != nil {
		t.Fatal(err)
	}
	items, err := j.List()
	if closeErr := j.Close(); err != nil || closeErr != nil || len(items) != 2 {
		t.Fatal(items, err, closeErr)
	}
	var pending string
	for _, it := range items {
		if it.State == "PENDING" {
			pending = it.Ticket
		} else if it.State != "DONE/RESULT" {
			t.Fatal(items)
		}
	}
	must(o, "resume", pending)
	must(o, "resume", pending)
	must(o, "result", pending)
	c, err := dial(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for path, want := range map[string]string{"/jobs/1": body, "/jobs/2": "{}"} {
		m, err := c.Read(ctx, path)
		if err != nil || m.Code != wire.Value || string(m.Body) != want {
			t.Fatal(path, m, err)
		}
	}
	if m, err := c.Read(ctx, "/jobs/3"); err != nil || m.Code != wire.Missing {
		t.Fatal("duplicate job", m, err)
	}
}

func TestRejectCLIOptions(t *testing.T) {
	for _, cs := range []struct {
		o    options
		args []string
	}{
		{options{addr: "0.0.0.0:1234"}, []string{"serve"}},
		{options{addr: "127.0.0.1:0", groupCommit: true}, []string{"read", "/a"}},
		{options{addr: "127.0.0.1:0", match: "new"}, []string{"delete", "/a"}},
		{options{addr: "127.0.0.1:0", match: "xyz"}, []string{"put", "/a", "a"}},
		{options{addr: "127.0.0.1:0", format: "invalid"}, []string{"put", "/a", "a"}},
		{options{addr: "127.0.0.1:0", input: "x"}, []string{"call", "/jobs", "{}"}},
		{options{addr: "127.0.0.1:0"}, []string{"invoke", "", "/jobs", "{}"}},
		{options{addr: "127.0.0.1:0"}, []string{"invoke", "step", "/jobs"}},
		{options{addr: "127.0.0.1:0"}, []string{"invoke", "step", "/other", "{}"}},
		{options{addr: "127.0.0.1:0"}, []string{"invoke", "step", "/jobs", "[]"}},
		{options{addr: "127.0.0.1:0", format: "text"}, []string{"invoke", "step", "/jobs", "{}"}},
		{options{addr: "127.0.0.1:0"}, []string{"resume", ""}},
		{options{addr: "127.0.0.1:0"}, []string{"resume", "0000000000000000000x"}},
		{options{addr: "127.0.0.1:0"}, []string{"resume", "00000000000000000000", "extra"}},
	} {
		if err := run(t.Context(), cs.o, cs.args); err == nil || strings.Contains(err.Error(), "ca.crt") {
			t.Fatalf("invalid input reached dial: %v", err)
		}
	}
}
