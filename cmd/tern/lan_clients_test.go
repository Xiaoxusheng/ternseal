package main

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal"
	"github.com/Xiaoxusheng/ternseal/internal/lanpki"
	"github.com/Xiaoxusheng/ternseal/store"
	"github.com/Xiaoxusheng/ternseal/wire"
)

func lanCommand(t *testing.T, o options, args ...string) {
	t.Helper()
	if err := run(t.Context(), o, args); err != nil {
		t.Fatalf("%s: %v", args[0], err)
	}
}

func lanCert(t *testing.T, o options) (string, string) {
	t.Helper()
	path := filepath.Join(o.dir, o.role+".crt")
	fp, err := lanpki.Fingerprint(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, fp
}

func newLANServer(t *testing.T) options {
	t.Helper()
	o := options{dir: t.TempDir(), addr: "127.0.0.1:0", role: "server"}
	lanCommand(t, o, "init-server")
	return o
}

func newLANClient(t *testing.T, server options) options {
	t.Helper()
	o := options{dir: t.TempDir(), addr: server.addr, role: "client"}
	sc, sf := lanCert(t, server)
	lanCommand(t, o, "init-client")
	lanCommand(t, o, "pair", sc, sf)
	return o
}

func startLAN(t *testing.T, server options) string {
	t.Helper()
	srv, db, err := listen(server)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	t.Cleanup(func() {
		if err := errors.Join(<-done, db.Close()); err != nil {
			t.Error(err)
		}
	})
	return srv.Addr().String()
}

func connectLAN(t *testing.T, o options, addr string) *tern.Client {
	t.Helper()
	o.addr = addr
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, err := dial(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestLANSharedClients(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	reject := func(o options, args ...string) {
		t.Helper()
		if err := run(ctx, o, args); err == nil {
			t.Fatalf("accepted %s", args[0])
		}
	}
	server := newLANServer(t)
	_, sf := lanCert(t, server)
	primary, writer, reader := newLANClient(t, server), newLANClient(t, server), newLANClient(t, server)
	pc, pf := lanCert(t, primary)
	wc, wf := lanCert(t, writer)
	rc, rf := lanCert(t, reader)
	reject(server, "pair-client", "read-only", rc, rf)
	lanCommand(t, server, "pair", pc, pf)

	// 直接按旧版本的服务、租户和主体写回执，防止新旧代码同时改名使测试误通过。
	call, err := tern.NewWrite(wire.Call, "/jobs", 3, []byte("{}"), nil)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := store.Open(filepath.Join(server.dir, "server.db"), store.Options{
		Service:   "ternseal-lan-" + sf,
		Authorize: func(store.Identity, wire.Message) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	receipt := legacy.Handle(store.Identity{Tenant: "paired", Principal: "client.tern.test"}, call)
	if err = legacy.Close(); err != nil || receipt.Code != wire.Result {
		t.Fatal(receipt.Code, err)
	}

	lanCommand(t, server, "pair-client", "read-only", rc, rf)
	lanCommand(t, server, "pair-client", "read-write", wc, wf)
	lanCommand(t, server, "clients")
	reject(server, "pair-client", "read-write", rc, rf)
	reject(server, "unpair-client", pf)
	reject(reader, "pair-client", "read-write", wc, wf)
	reject(reader, "clients")
	reject(reader, "unpair-client", rf)

	request := func(t *testing.T, c *tern.Client, req wire.Message, code wire.Code) wire.Message {
		t.Helper()
		res, err := c.RoundTrip(ctx, req)
		if err != nil || res.Code != code {
			t.Fatalf("%s: got %s, want %s (%v)", req.Code, res.Code, code, err)
		}
		return res
	}
	check, err := tern.Reference(call, wire.Check)
	if err != nil {
		t.Fatal(err)
	}
	var other wire.Message
	server.groupCommit = true
	t.Run("shared resources and private receipts", func(t *testing.T) {
		addr := startLAN(t, server)
		p, w, r := connectLAN(t, primary, addr), connectLAN(t, writer, addr), connectLAN(t, reader, addr)
		if got := request(t, p, check, wire.Result); !bytes.Equal(got.Body, receipt.Body) {
			t.Fatal("primary lost legacy receipt")
		}
		request(t, w, check, wire.Unseen)
		other = request(t, w, call, wire.Result)
		if bytes.Equal(other.Body, receipt.Body) {
			t.Fatal("writer replayed the primary receipt")
		}
		put, err := tern.NewWrite(wire.Put, "/shared", 1, []byte{0, 1, 255}, nil)
		if err != nil {
			t.Fatal(err)
		}
		stored := request(t, w, put, wire.Stored)
		del, err := tern.NewWrite(wire.Delete, "/shared", 0, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		seal, err := tern.Reference(del, wire.Seal)
		if err != nil {
			t.Fatal(err)
		}
		for _, req := range []wire.Message{put, del, call, check, seal} {
			request(t, r, req, wire.Denied)
		}
		value, err := r.Read(ctx, "/shared")
		if err != nil || value.Code != wire.Value || !bytes.Equal(value.Body, put.Body) ||
			!bytes.Equal(value.Fields[wire.Version], stored.Fields[wire.Version]) {
			t.Fatal("read-only client could not read exact uploaded version", err)
		}
		job, err := r.Read(ctx, "/jobs/1")
		if err != nil || job.Code != wire.Value || !bytes.Equal(job.Body, call.Body) {
			t.Fatal("existing job body not shared", err)
		}
	})
	server.groupCommit = false
	lanCommand(t, server, "unpair-client", rf)
	reject(server, "unpair-client", rf)
	t.Run("restart after revocation", func(t *testing.T) {
		addr := startLAN(t, server)
		w := connectLAN(t, writer, addr)
		if got := request(t, w, check, wire.Result); !bytes.Equal(got.Body, other.Body) {
			t.Fatal("writer lost receipt after restart")
		}
		reader.addr = addr
		// QUIC 客户端可能在服务端验证客户端证书之前结束 Dial，必须同时检查请求。
		if c, err := dial(ctx, reader); err == nil {
			defer c.Close()
			if _, err := c.Read(ctx, "/shared"); err == nil {
				t.Fatal("revoked certificate passed mTLS")
			}
		}
	})
}
