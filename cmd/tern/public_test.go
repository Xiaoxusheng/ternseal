package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal"
	"github.com/Xiaoxusheng/ternseal/internal/lanpki"
	"github.com/Xiaoxusheng/ternseal/live"
	"github.com/Xiaoxusheng/ternseal/wire"
)

func TestPublicScope(t *testing.T) {
	for _, tc := range []struct {
		addr           string
		client, server bool
	}{
		{"edge.example.org:443", true, false}, {"[2001:db8::1]:4443", true, true}, {"198.51.100.10:7443", true, true},
		{"127.0.0.1:0", false, true}, {"[::]:8443", false, false}, {"0.0.0.0:7443", false, false}, {"[ff02::1]:7443", false, false},
		{"bad_name:7443", false, false}, {"[fe80::1%test]:7443", false, false}, {"example.org:99999", false, false},
	} {
		for _, server := range []bool{false, true} {
			role, cmd, want := "client", "subscribe", tc.client
			if server {
				role, cmd, want = "server", "serve-live", tc.server
			}
			o := options{addr: tc.addr, role: role, public: true}
			if err := validateOptions(o, cmd, nil); (err == nil) != want {
				t.Fatalf("%s %s: %v", role, tc.addr, err)
			}
			o.role = ""
			if validateOptions(o, cmd, nil) == nil {
				t.Fatal("demo identity accepted")
			}
		}
	}
	for _, bad := range []string{"bad", "127.0.0.1/8", "::ffff:127.0.0.1/128"} {
		if validateOptions(options{addr: "127.0.0.1:0", public: true, role: "server", allowCIDR: bad}, "serve", nil) == nil {
			t.Fatal(bad)
		}
	}
}

func publicPair(t *testing.T) (options, options) {
	t.Helper()
	s := newLANServer(t)
	c := newLANClient(t, s)
	p, f := lanCert(t, c)
	lanCommand(t, s, "pair", p, f)
	s.public, c.public = true, true
	s.allowCIDR = "127.0.0.1/32"
	return s, c
}

func TestPublicDNSAndStore(t *testing.T) {
	s, c := publicPair(t)
	addr := startLAN(t, s)
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	c.addr = net.JoinHostPort("localhost", port)
	c.bindIP = "127.0.0.1"
	lanCommand(t, c, "put", "/example", "public")
	lanCommand(t, c, "read", "/example")
}

func TestPublicIPv6(t *testing.T) {
	packet, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skip("IPv6 loopback not available")
	}
	packet.Close()
	s, c := publicPair(t)
	s.addr, s.allowCIDR = "[::1]:0", "::1/128"
	c.bindIP = "::1"
	c.addr = startLiveCLI(t, s)
	lanCommand(t, c, "publish", "news", "IPv6")
}

func TestPublicReloadAndRevoke(t *testing.T) {
	s, c := publicPair(t)
	ctx, cancel := context.WithTimeout(t.Context(), 16*time.Second)
	defer cancel()
	c.addr = startLiveCLI(t, s)
	first := connectLiveCLI(t, ctx, c)
	pos, err := first.Publish(ctx, "notice", []byte("start"))
	if err != nil {
		t.Fatal(err)
	}
	reader := newLANClient(t, options{addr: s.addr, role: "server", dir: s.dir})
	path, fp := lanCert(t, reader)
	if err = lanpki.PairClient(s.dir, lanpki.ReadOnly, path, fp); err != nil {
		t.Fatal(err)
	}
	reader.addr, reader.public = c.addr, true
	time.Sleep(1100 * time.Millisecond)
	rc := connectLiveCLI(t, ctx, reader)
	if _, err = rc.Publish(ctx, "notice", []byte("no")); !errors.Is(err, live.ErrDenied) {
		t.Fatal("reader wrote", err)
	}
	sub, err := rc.Subscribe(ctx, "notice", pos, false)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	if err = lanpki.Revoke(s.dir, fp); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, e := sub.Next(); done <- e }()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("revoked watcher received event")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("revocation did not close idle session")
	}
	if _, err = first.Publish(ctx, "notice", []byte("still here")); err != nil {
		t.Fatal(err)
	}
	if err = lanpki.UnpairClient(s.dir, fp); err != nil {
		t.Fatal(err)
	}
	if err = lanpki.PairClient(s.dir, lanpki.ReadWrite, path, fp); err == nil {
		t.Fatal("accepted a revoked certificate")
	}
}

func TestPublicCertificateRotation(t *testing.T) {
	s, c := publicPair(t)
	ctx, cancel := context.WithTimeout(t.Context(), 18*time.Second)
	defer cancel()
	c.addr = startLiveCLI(t, s)
	before := connectLiveCLI(t, ctx, c)
	pos, err := before.Publish(ctx, "test", []byte("first"))
	if err != nil {
		t.Fatal(err)
	}
	oldCfg, err := clientTLS(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]options{{s, c}, {c, s}} {
		local, remote := pair[0], pair[1]
		_, old := lanCert(t, local)
		path, fp, e := lanpki.NewCredential(local.dir, local.role)
		if e != nil {
			t.Fatal(e)
		}
		if lanpki.ReplacePeer(remote.dir, remote.role, strings.Repeat("0", 64), path, fp) == nil {
			t.Fatal("stale peer accepted")
		}
		if e = lanpki.ReplacePeer(remote.dir, remote.role, old, path, fp); e != nil {
			t.Fatal(e)
		}
		if e = lanpki.Activate(local.dir, local.role, fp); e != nil {
			t.Fatal(e)
		}
		if got, e := lanpki.ActivePath(local.dir, local.role); e != nil || got != path {
			t.Fatal("active path", e)
		}
	}
	time.Sleep(1200 * time.Millisecond)
	if wrong, e := live.Dial(ctx, c.addr, oldCfg); e == nil {
		defer wrong.Close()
		if _, e = wrong.Publish(ctx, "test", []byte("unexpected")); e == nil {
			t.Fatal("old pin accepted")
		}
	}
	after := connectLiveCLI(t, ctx, c)
	next, err := after.Publish(ctx, "test", []byte("second"))
	if err != nil || next.Seq != 2 || pos.Epoch != next.Epoch {
		t.Fatal("history lost during rotation", err)
	}
	if before.ServerFingerprint() == after.ServerFingerprint() {
		t.Fatal("unchanged server identity")
	}
	if _, err = before.Publish(ctx, "test", []byte("unexpected")); err == nil {
		t.Fatal("old client can still write")
	}
}

func TestPublicFailClosed(t *testing.T) {
	s, c := publicPair(t)
	r := lanpki.NewRegistry(s.dir)
	cfg, e := clientTLS(c)
	if e != nil {
		t.Fatal(e)
	}
	if !r.Active(cfg.Certificates[0].Leaf) {
		t.Fatal("not authorized")
	}
	if e = os.WriteFile(filepath.Join(s.dir, "active-server"), []byte("broken"), 0600); e != nil {
		t.Fatal(e)
	}
	time.Sleep(1100 * time.Millisecond)
	if r.Active(cfg.Certificates[0].Leaf) {
		t.Fatal("stale authorization")
	}
	if _, e = r.TLS(); e == nil {
		t.Fatal("invalid credentials accepted")
	}
}

func TestPublicLimit(t *testing.T) {
	s, c := publicPair(t)
	s.maxDB = 1
	c.addr = startLAN(t, s)
	cli := connectLAN(t, c, c.addr)
	var accepted int
	for i := 0; i < 30; i++ {
		req, err := tern.NewWrite(wire.Put, fmt.Sprintf("/value/%d", i), 2, []byte(strings.Repeat("a", 60000)), nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := cli.RoundTrip(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
		if got.Code == wire.Busy {
			break
		}
		if got.Code != wire.Stored {
			t.Fatal(got.Code)
		}
		accepted++
	}
	if accepted == 0 || accepted == 30 {
		t.Fatal("missing high water mark", accepted)
	}
}

// 仅对当前测试连接的回环密文丢包，校验客户端实际收到的二进制载荷和游标。
func TestPublicLossAndReplay(t *testing.T) {
	s, c := publicPair(t)
	service := netip.MustParseAddrPort(startLiveCLI(t, s))
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var enabled atomic.Bool
	var dropped atomic.Int64
	done := make(chan struct{})
	defer func() { sock.Close(); <-done }()
	go func() {
		defer close(done)
		var buf [65536]byte
		var peer netip.AddrPort
		var count [2]int
		for {
			n, from, err := sock.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				return
			}
			to, index := service, 0
			if from == service {
				to, index = peer, 1
			} else if !peer.IsValid() {
				peer = from
			} else if peer != from {
				continue
			}
			if enabled.Load() {
				count[index]++
				if count[index]%10 == 0 {
					dropped.Add(1)
					continue
				}
			}
			if _, err = sock.WriteToUDPAddrPort(buf[:n], to); err != nil {
				return
			}
		}
	}()
	c.addr = sock.LocalAddr().String()
	ctx, cancel := context.WithTimeout(t.Context(), 18*time.Second)
	defer cancel()
	client := connectLiveCLI(t, ctx, c)
	sub, err := client.Subscribe(ctx, "loss", live.Cursor{}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	enabled.Store(true)
	for i := range 3 {
		body := bytes.Repeat([]byte{0xff, byte(i)}, live.MaxMessage/2)
		pos, err := client.Publish(ctx, "loss", body)
		if err != nil {
			t.Fatal(err)
		}
		ev, err := sub.Next()
		if err != nil || ev.Cursor != pos || !bytes.Equal(body, ev.Data) {
			t.Fatal("corrupted event", err)
		}
		if err = sub.Ack(); err != nil {
			t.Fatal(err)
		}
	}
	if dropped.Load() == 0 {
		t.Fatal("no datagrams dropped")
	}
}
