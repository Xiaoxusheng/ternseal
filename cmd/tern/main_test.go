package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDemo(t *testing.T) {
	if err := run(t.Context(), options{addr: "127.0.0.1:0"}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestLocalCLI(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	o := options{addr: "127.0.0.1:0", dir: t.TempDir()}
	must := func(opt options, args ...string) {
		t.Helper()
		if err := run(ctx, opt, args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	must(o, "init")
	if err := run(ctx, o, []string{"init"}); err == nil {
		t.Fatal("overwrote private state")
	}
	s, db, err := listen(o)
	if err != nil {
		t.Fatal(err)
	}
	o.addr = s.Addr().String()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	closeServer := func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}
	defer closeServer()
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

func TestRejectCLIOptions(t *testing.T) {
	for _, cs := range []struct {
		o    options
		args []string
	}{
		{options{addr: "0.0.0.0:1234"}, []string{"serve"}},
		{options{addr: "127.0.0.1:0", match: "new"}, []string{"delete", "/a"}},
		{options{addr: "127.0.0.1:0", match: "xyz"}, []string{"put", "/a", "a"}},
		{options{addr: "127.0.0.1:0", format: "invalid"}, []string{"put", "/a", "a"}},
		{options{addr: "127.0.0.1:0", input: "x"}, []string{"call", "/jobs", "{}"}},
	} {
		if err := run(t.Context(), cs.o, cs.args); err == nil || strings.Contains(err.Error(), "ca.crt") {
			t.Fatalf("invalid input reached dial: %v", err)
		}
	}
}
