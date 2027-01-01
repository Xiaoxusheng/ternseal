package clusterpki

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/internal/link"
)

func generated(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := Generate(root); err != nil {
		t.Fatal(err)
	}
	return root
}

func peerConfig(t *testing.T, root, id string) *tls.Config {
	t.Helper()
	cfg, err := Peer(filepath.Join(root, id), id)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClientAuth != tls.RequireAndVerifyClientCert || cfg.ClientCAs == nil || cfg.RootCAs == nil || cfg.ServerName != "" || !cfg.SessionTicketsDisabled || cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13 {
		t.Fatal("expected static TLS 1.3 peer configuration")
	}
	return cfg
}

// 使用真实的 TLS 握手同时检查两端的验证结果。TLS 1.3 客户端可能先于服务端返回。
func handshake(t *testing.T, sc, cc *tls.Config, ok bool) {
	t.Helper()
	s, c := net.Pipe()
	deadline := time.Now().Add(5 * time.Second)
	if err := errors.Join(s.SetDeadline(deadline), c.SetDeadline(deadline)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- tls.Server(s, sc).HandshakeContext(t.Context())
		s.Close()
	}()
	ce := tls.Client(c, cc).HandshakeContext(t.Context())
	c.Close()
	se := <-done
	if err := errors.Join(se, ce); errors.Is(err, os.ErrDeadlineExceeded) || ok != (err == nil) {
		t.Fatalf("handshake success expected %t, server: %v, client: %v", ok, se, ce)
	}
}

func TestClusterPeerTLS(t *testing.T) {
	root := generated(t)
	for _, from := range nodes {
		base := peerConfig(t, root, from)
		for _, to := range nodes {
			client := base.Clone()
			client.ServerName = PeerName(to)
			handshake(t, peerConfig(t, root, to), client, from != to)
		}
	}
	if PeerName("n4") != "" {
		t.Fatal("unknown peer has a DNS name")
	}
	incoming := peerConfig(t, root, "n1")
	outgoing := peerConfig(t, root, "n2").Clone()
	outgoing.ServerName = PeerName("n3")
	handshake(t, incoming, outgoing, false)
	outgoing.ServerName = PeerName("n1")
	outgoing.Certificates = nil
	handshake(t, incoming, outgoing, false)
	outside := peerConfig(t, generated(t), "n2").Clone()
	outside.ServerName = PeerName("n1")
	// 外部集群即使信任本集群，也不能让本集群反向信任它。
	outside.RootCAs = incoming.RootCAs
	handshake(t, incoming, outside, false)
	// 单独核对已过链验证后的成员白名单，未知节点不得以自选名称加入。
	unknown := &x509.Certificate{DNSNames: []string{"n4.raft.tern.test"}}
	unknown.Subject.SerialNumber = "n4"
	if incoming.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{unknown}, VerifiedChains: [][]*x509.Certificate{{unknown}}}) == nil {
		t.Fatal("unknown member accepted")
	}
}

func TestClusterApplicationTLS(t *testing.T) {
	root := generated(t)
	cli, err := Client(filepath.Join(root, "client"))
	if err != nil {
		t.Fatal(err)
	}
	cli, err = link.Credentials(cli, Host, "tern/1-d01", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range nodes {
		server, err := Server(filepath.Join(root, id))
		if err != nil {
			t.Fatal(err)
		}
		server, err = link.Credentials(server, Host, "tern/1-d01", true)
		if err != nil {
			t.Fatal(err)
		}
		handshake(t, server, cli, true)
		anonymous := cli.Clone()
		anonymous.Certificates = nil
		handshake(t, server, anonymous, false)
	}
	other, err := Server(filepath.Join(generated(t), "n1"))
	if err != nil {
		t.Fatal(err)
	}
	other, err = link.Credentials(other, Host, "tern/1-d01", true)
	if err != nil {
		t.Fatal(err)
	}
	handshake(t, other, cli, false)

	// 让拨号端信任正确服务根，独立验证服务端不接纳另一通道的身份证书。
	app, err := Server(filepath.Join(root, "n1"))
	if err != nil {
		t.Fatal(err)
	}
	peer := peerConfig(t, root, "n1")
	asPeer := peerConfig(t, root, "n2").Clone()
	asPeer.ServerName = PeerName("n1")
	asPeer.Certificates = cli.Certificates
	handshake(t, peer, asPeer, false)
	asClient := cli.Clone()
	asClient.Certificates = peer.Certificates
	handshake(t, app, asClient, false)
}

func readFile(t *testing.T, dir, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestClusterIdentityFiles(t *testing.T) {
	root := generated(t)
	seen := map[string]bool{}
	n1 := filepath.Join(root, "n1")
	appCA, peerCA := readFile(t, n1, "app-ca.crt"), readFile(t, n1, "peer-ca.crt")
	if bytes.Equal(appCA, peerCA) {
		t.Fatal("shared application and raft CA")
	}
	for _, id := range []string{"client", "n1", "n2", "n3"} {
		dir := filepath.Join(root, id)
		files, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		expected := []string{"app-ca.crt", "client.crt", "client.key"}
		if id != "client" {
			expected = []string{"app-ca.crt", "peer-ca.crt", "peer.crt", "peer.key", "server.crt", "server.key"}
			if !bytes.Equal(readFile(t, dir, "peer-ca.crt"), peerCA) {
				t.Fatal("mismatched peer root")
			}
		}
		if !bytes.Equal(readFile(t, dir, "app-ca.crt"), appCA) {
			t.Fatal("mismatched app root")
		}
		if len(files) != len(expected) {
			t.Fatal("unexpected identity files")
		}
		for _, f := range files {
			if !slices.Contains(expected, f.Name()) {
				t.Fatal("unexpected identity file")
			}
			if filepath.Ext(f.Name()) == ".key" {
				key := string(readFile(t, dir, f.Name()))
				if seen[key] {
					t.Fatal("private key reused")
				}
				seen[key] = true
			}
		}
	}
	if len(seen) != 7 {
		t.Fatal("incomplete identity set")
	}
	if err := Generate(root); !errors.Is(err, os.ErrExist) {
		t.Fatalf("regenerated identities: %v", err)
	}
	if !bytes.Equal(appCA, readFile(t, n1, "app-ca.crt")) {
		t.Fatal("replaced existing trust root")
	}
	if _, err := Client(n1); err == nil {
		t.Fatal("node used as client")
	}
	if _, err := Server(filepath.Join(root, "client")); err == nil {
		t.Fatal("client used as node")
	}
	if _, err := Peer(n1, "n2"); err == nil {
		t.Fatal("switched node ID")
	}
	if _, err := Peer(n1, "n4"); err == nil {
		t.Fatal("invalid node ID")
	}
}

func TestClusterRejectMixedIdentities(t *testing.T) {
	root := generated(t)
	dir := filepath.Join(root, "n1")
	replace := func(from string, files ...string) {
		for _, file := range files {
			if err := os.WriteFile(filepath.Join(dir, file), readFile(t, from, file), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	other := filepath.Join(generated(t), "n1")
	replace(other, "peer-ca.crt", "peer.crt", "peer.key")
	if _, err := Peer(dir, "n1"); err == nil {
		t.Fatal("mixed identities from different clusters")
	}
	replace(other, "app-ca.crt")
	if _, err := Server(dir); err == nil {
		t.Fatal("accepted wrong local root")
	}
	replace(other, "server.crt", "server.key")
	if _, err := Peer(dir, "n1"); err != nil {
		t.Fatal(err)
	}
	ca := readFile(t, dir, "app-ca.crt")
	if err := os.WriteFile(filepath.Join(dir, "app-ca.crt"), bytes.Repeat(ca, 2), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Server(dir); err == nil {
		t.Fatal("accepted extra trust root")
	}
}
