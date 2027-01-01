package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/cluster"
)

func clusterArgs(t *testing.T) []string {
	t.Helper()
	args := []string{"cluster-init"}
	for range 3 {
		app, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer app.Close()
		peer, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		args = append(args, app.LocalAddr().String(), peer.Addr().String())
	}
	return args
}

func TestClusterCLIValidation(t *testing.T) {
	root := filepath.Join(t.TempDir(), "group")
	args := clusterArgs(t)
	reject := func(o options, args ...string) {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := run(ctx, o, args); err == nil || errors.Is(err, context.Canceled) {
			t.Fatalf("expected local rejection of %s, got %v", args[0], err)
		}
	}
	var value string
	if nonemptyOption(&value)("") == nil || nonemptyOption(&value)("test") != nil || value != "test" {
		t.Fatal("empty or missing option")
	}
	reject(options{dir: root}, args[:6]...)
	for _, o := range []options{
		{addr: "127.0.0.1:7443"}, {bindIP: "127.0.0.1", public: true}, {allowCIDR: "127.0.0.1/32", public: true},
		{mirror: "other"}, {maxDB: 1}, {groupCommit: true}, {reconnect: true}, {maxReceipts: 1},
		{maxSeals: 1}, {recoveryMiB: 1}, {checkpoint: "step"}, {downloadWindow: 1},
	} {
		o.dir = root
		reject(o, args...)
	}
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("invalid init left files")
	}
	lanCommand(t, options{dir: root}, args...)
	reject(options{dir: root}, args...)
	reject(options{dir: root}, "init")
	client, node := filepath.Join(root, "client"), filepath.Join(root, "n1")
	reject(options{dir: client}, "cluster-serve")
	reject(options{dir: node}, "cluster-serve", "extra")
	reject(options{dir: node, allowCIDR: "127.0.0.1/32"}, "cluster-serve")
	for _, prefix := range []string{"bad", "127.0.0.1/8", "::ffff:127.0.0.1/128"} {
		reject(options{dir: node, public: true, allowCIDR: prefix}, "cluster-serve")
	}
	reject(options{dir: node}, "list")
	reject(options{dir: node, clusterWAN: true}, "cluster-serve")
	reject(options{dir: client, clusterWAN: true}, "list")
	reject(options{dir: root, clusterWAN: true}, "demo")
	for _, cmd := range []string{"serve", "serve-live", "serve-files", "init", "init-client", "demo"} {
		reject(options{dir: client}, cmd)
	}
	for _, o := range []options{
		{addr: "127.0.0.1:7443"}, {addr: "127.0.0.1:7444"}, {public: true, allowCIDR: "127.0.0.1/32"},
		{maxDB: 1}, {mirror: "other"}, {reconnect: true}, {bindIP: "127.0.0.1", public: true},
	} {
		o.dir = client
		reject(o, "list")
	}
	for _, o := range []options{{bindIP: "127.0.0.1"}, {bindIP: "0.0.0.0", public: true}, {bindIP: "::ffff:127.0.0.1", public: true}} {
		o.dir = client
		reject(o, "read", "/")
	}
	for _, dir := range []string{root, client, node} {
		for _, file := range []string{"server.db", "client.db"} {
			if _, err := os.Stat(filepath.Join(dir, file)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unexpected single-node state")
			}
		}
	}
	if err := os.WriteFile(filepath.Join(client, "lan-role"), []byte("client"), 0600); err != nil {
		t.Fatal(err)
	}
	reject(options{dir: client}, "list")
	if err := os.Remove(filepath.Join(node, "cluster.json")); err != nil {
		t.Fatal(err)
	}
	reject(options{dir: node}, "init")
}

func TestClusterCLIBindingAndOfflineReceipt(t *testing.T) {
	root := filepath.Join(t.TempDir(), "group")
	lanCommand(t, options{dir: root, public: true}, clusterArgs(t)...)
	allow, err := clusterPrefix(options{public: true, allowCIDR: "127.0.0.1/32"})
	if err != nil || allow != netip.MustParsePrefix("127.0.0.1/32") {
		t.Fatal("invalid client prefix")
	}
	for _, id := range []string{"n1", "n2", "n3"} {
		n, err := cluster.Start(filepath.Join(root, id), cluster.Options{Public: true, AllowFrom: allow})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := n.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	o := options{dir: filepath.Join(root, "client"), public: true, bindIP: "127.0.0.1"}
	lanCommand(t, o, "invoke", "first", "/jobs", "{}")
	lanCommand(t, o, "prepare", "/jobs", "{}")
	// 仅有 IPv4 入口。IPv6 源地址不能静默退回自动选卡。
	wrong := o
	wrong.bindIP = "::1"
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	if err := run(ctx, wrong, []string{"read", "/"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("source binding ignored: %v", err)
	}
	o.bindIP = ""
	if err := os.Remove(filepath.Join(o.dir, "client.key")); err != nil {
		t.Fatal(err)
	}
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
		for _, item := range items {
			if item.State == state {
				return item.Ticket
			}
		}
		t.Fatalf("missing %s", state)
		return ""
	}
	lanCommand(t, o, "list")
	lanCommand(t, o, "result", ticket("DONE/RESULT"))
	id := ticket("PENDING")
	if err := run(t.Context(), o, []string{"seal", id}); err == nil {
		t.Fatal("sealed without network credential")
	}
	if ticket("STOPPING") != id {
		t.Fatal("offline stop decision lost")
	}
}
