//go:build terncompare

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	tern "github.com/Xiaoxusheng/ternseal"
	"github.com/Xiaoxusheng/ternseal/internal/link"
	"github.com/Xiaoxusheng/ternseal/internal/localpki"
	"github.com/Xiaoxusheng/ternseal/store"
	"github.com/Xiaoxusheng/ternseal/wire"
	"google.golang.org/grpc"
)

var (
	role     = flag.String("role", "", "init, server or client")
	state    = flag.String("dir", "", "independent private benchmark directory")
	protocol = flag.String("protocol", "", "tern, http2 or grpc")
	endpoint = flag.String("addr", "", "server [IPv6]:port")
	bindIP   = flag.String("bind-ip", "", "client source IPv6")
	writes   = flag.Int("writes", 80, "timed PUTs per case")
)

func v6(ip netip.Addr) bool {
	return ip.Is6() && !ip.Is4In6() && ip.Zone() == "" && (ip.IsLoopback() || ip.IsGlobalUnicast())
}

// TestPairedBenchmark 仅显式指定角色时启用。每端保留自己的临时私钥，
// 只信任通过独立可信通道取得的对端测试 CA。所有身份和数据目录必须专用于本次试验。
func TestPairedBenchmark(t *testing.T) {
	if *role == "" {
		t.Skip("paired benchmark requires an explicit role")
	}
	if *state == "" {
		t.Fatal("missing -dir")
	}
	if *role == "init" {
		if err := os.Mkdir(*state, 0700); err != nil {
			t.Fatal(err)
		}
		if err := localpki.Generate(*state); err != nil {
			t.Fatal(err)
		}
		return
	}
	if *role != "server" && *role != "client" {
		t.Fatal("invalid -role")
	}
	if *writes < 80 || *writes > 10000 {
		t.Fatal("require 80..10000 timed writes")
	}
	if *protocol != "tern" && *protocol != "http2" && *protocol != "grpc" {
		t.Fatal("invalid -protocol")
	}
	target, err := netip.ParseAddrPort(*endpoint)
	if err != nil || !v6(target.Addr()) || target.Port() == 0 {
		t.Fatal("require a specific server [IPv6]:port")
	}
	source, err := netip.ParseAddr(*bindIP)
	if (*role == "client" && (err != nil || !v6(source))) || (*role == "server" && *bindIP != "") {
		t.Fatal("only clients must specify a source IPv6 address")
	}
	peer, err := os.ReadFile(filepath.Join(*state, "peer.crt"))
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(peer)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		t.Fatal("expected a single peer CA certificate")
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !ca.IsCA {
		t.Fatal("invalid peer CA")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	dir, err := os.MkdirTemp(*state, "case-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 180*time.Second)
	defer cancel()
	if *role == "server" {
		if err := pairedServer(ctx, dir, roots); err != nil {
			t.Fatal(err)
		}
		return
	}
	result, err := pairedClient(ctx, dir, source, ca, roots)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("RESULT {\"protocol\":%q,\"workers\":8,\"writes\":%d,\"seconds\":%.6f,\"rps\":%.3f,\"p50_ms\":%.6f,\"p95_ms\":%.6f,\"p99_ms\":%.6f,\"handshakes\":%d}\n",
		*protocol, *writes, result.elapsed.Seconds(), float64(*writes)/result.elapsed.Seconds(), result.p50, result.p95, result.p99, result.handshakes)
}

func pairedServer(ctx context.Context, dir string, roots *x509.CertPool) (err error) {
	cfg, err := localpki.Server(*state)
	if err != nil {
		return err
	}
	cfg.ClientCAs = roots
	id := store.Identity{Tenant: "bench", Principal: localpki.ClientName}
	db, err := store.Open(filepath.Join(dir, "store.db"), store.Options{
		Service: "bench", GroupCommit: true,
		Authorize: func(actual store.Identity, _ wire.Message) bool { return actual == id },
	})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	var handled atomic.Int64
	done := make(chan struct{})
	// 预置、预热、正式写入、首笔 CHECK、最终 READ。
	expected := int64(1 + min(*writes/10, 64) + *writes + 2)
	h := func(_ context.Context, cert *x509.Certificate, req wire.Message) wire.Message {
		if len(cert.DNSNames) != 1 || cert.DNSNames[0] != id.Principal {
			return wire.Message{Code: wire.Denied}
		}
		res := db.Handle(id, req)
		if handled.Add(1) == expected {
			close(done)
		}
		return res
	}
	stop, err := servePeer(ctx, cfg, h)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, stop()) }()
	fmt.Println("READY")
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-done:
	}
	// 最后一个 READ 刚离开存储层，须给传输层留出发包时间。两端退出码都要核对。
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(2 * time.Second):
	}
	if handled.Load() != expected {
		return errors.New("unexpected server request count")
	}
	fmt.Printf("VERIFIED %d requests\n", expected)
	return nil
}

func servePeer(ctx context.Context, cfg *tls.Config, h tern.Handler) (func() error, error) {
	if *protocol == "tern" {
		srv, err := tern.Listen(*endpoint, localpki.Host, cfg, h)
		if err != nil {
			return nil, err
		}
		serveCtx, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- srv.Serve(serveCtx) }()
		return func() error { cancel(); return <-done }, nil
	}
	ln, err := net.Listen("tcp6", *endpoint)
	if err != nil {
		return nil, err
	}
	if *protocol == "grpc" {
		return grpcServer(ln, cfg, h), nil
	}
	return httpServer(ln, cfg, h), nil
}

func pairedClient(ctx context.Context, dir string, source netip.Addr, ca *x509.Certificate, roots *x509.CertPool) (r result, err error) {
	cfg, err := localpki.Client(*state)
	if err != nil {
		return r, err
	}
	cfg.RootCAs = roots
	handshakes := expectHandshake(cfg)
	dialer := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(source, 0))}
	var client session
	switch *protocol {
	case "tern":
		conn, e := tern.Dial(link.WithLocalAddr(ctx, source), *endpoint, cfg)
		if e != nil {
			return r, e
		}
		client = session{conn.RoundTrip, conn.Close}
	case "http2":
		client = httpClient(*endpoint, cfg, dialer.DialContext)
	case "grpc":
		client, err = grpcClient(*endpoint, cfg, grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp6", addr)
		}))
		if err != nil {
			return r, err
		}
	}
	defer func() { err = errors.Join(err, client.close()) }()
	o := options{writes: *writes, group: true, journalDelay: time.Millisecond}
	return measureSession(ctx, dir, o, wire.Put, 8, *writes, client, nil, handshakes, scopeFor(*protocol, ca.Raw, cfg))
}
