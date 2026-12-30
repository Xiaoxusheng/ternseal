package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Xiaoxusheng/ternseal/internal/lanpki"
)

func TestLANAddressScope(t *testing.T) {
	for _, s := range []string{"192.168.1.2:7443", "10.2.0.8:7443", "172.16.2.3:7443", "[fd00::1]:7443"} {
		if validateEndpoint(s, "") == nil {
			t.Errorf("demo allowed %s", s)
		}
		for _, role := range []string{"server", "client"} {
			if err := validateEndpoint(s, role); err != nil {
				t.Fatal(s, err)
			}
		}
	}
	for _, s := range []string{"0.0.0.0:7443", "[::]:7443", "198.51.100.10:7443", "255.255.255.255:1", "[ff02::1]:1", "[::ffff:10.0.0.1]:7443", "bad"} {
		if validateEndpoint(s, "server") == nil {
			t.Errorf("allowed %s", s)
		}
	}
}

func TestPairedCLI(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	server := options{dir: t.TempDir(), addr: "127.0.0.1:0"}
	client := options{dir: t.TempDir(), addr: "127.0.0.1:0"}
	must := func(o options, args ...string) {
		t.Helper()
		if err := run(ctx, o, args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	fail := func(o options, args ...string) {
		t.Helper()
		if err := run(ctx, o, args); err == nil {
			t.Fatalf("unexpected success: %v", args)
		}
	}
	must(server, "init-server")
	must(client, "init-client")
	must(client, "fingerprint")
	fail(client, "init-server")
	fail(server, "init")
	fail(client, "serve")
	fail(server, "list")
	fail(server, "serve") // 未配对
	sc := filepath.Join(server.dir, "server.crt")
	cc := filepath.Join(client.dir, "client.crt")
	sf, err := lanpki.Fingerprint(sc)
	if err != nil {
		t.Fatal(err)
	}
	cf, err := lanpki.Fingerprint(cc)
	if err != nil {
		t.Fatal(err)
	}
	fail(server, "pair", cc, strings.Repeat("0", 64))
	must(server, "pair", cc, cf)
	must(client, "pair", sc, sf)
	fail(client, "pair", sc, sf)
	for _, key := range []string{filepath.Join(client.dir, "server.key"), filepath.Join(server.dir, "client.key")} {
		if _, err := os.Stat(key); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("unexpected peer key", key)
		}
	}
	server.role = "server"
	server.groupCommit = true
	srv, db, err := listen(server)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	defer func() {
		cancel()
		if err := errors.Join(<-done, db.Close()); err != nil {
			t.Error(err)
		}
	}()
	client.addr = srv.Addr().String()
	must(client, "put", "/lan", "two devices")
	must(client, "read", "/lan")
	must(client, "call", "/jobs", "{}")
	j, err := openJournal(client.dir)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := j.List()
	if err != nil {
		t.Fatal(err)
	}
	if err = j.Close(); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatal(entries)
	}
	for _, e := range entries {
		if e.State != "DONE/RESULT" && e.State != "DONE/STORED" {
			t.Fatal(e)
		}
		must(client, "check", e.Ticket)
	}
}
