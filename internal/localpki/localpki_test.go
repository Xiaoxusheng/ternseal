package localpki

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
)

func configPair(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "demo")
	if err := Generate(dir); err != nil {
		t.Fatal(err)
	}
	server, err := Server(dir)
	if err != nil {
		t.Fatal(err)
	}
	client, err := Client(dir)
	if err != nil {
		t.Fatal(err)
	}
	return server, client
}

func handshake(t *testing.T, sc, cc *tls.Config) (serverErr, clientErr error) {
	t.Helper()
	s, c := net.Pipe()
	deadline := time.Now().Add(5 * time.Second)
	if err := s.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := c.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		result <- tls.Server(s, sc).Handshake()
		s.Close()
	}()
	clientErr = tls.Client(c, cc).Handshake()
	c.Close()
	return <-result, clientErr
}

func TestMutualTLS(t *testing.T) {
	server, client := configPair(t)
	for _, item := range []struct {
		cfg   *tls.Config
		name  string
		usage x509.ExtKeyUsage
	}{
		{server, Host, x509.ExtKeyUsageServerAuth},
		{client, ClientName, x509.ExtKeyUsageClientAuth},
	} {
		cert, err := x509.ParseCertificate(item.cfg.Certificates[0].Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(cert.DNSNames, []string{item.name}) || !slices.Equal(cert.ExtKeyUsage, []x509.ExtKeyUsage{item.usage}) || cert.IsCA {
			t.Fatalf("unexpected identity for %s", item.name)
		}
		if item.cfg.MinVersion != tls.VersionTLS13 || item.cfg.MaxVersion != tls.VersionTLS13 || !item.cfg.SessionTicketsDisabled {
			t.Fatal("unexpected TLS version or session settings")
		}
	}
	if se, ce := handshake(t, server, client); se != nil || ce != nil {
		t.Fatalf("server: %v, client: %v", se, ce)
	}
	missing := client.Clone()
	missing.Certificates = nil
	if se, _ := handshake(t, server, missing); se == nil {
		t.Fatal("server accepted anonymous client")
	}
	wrongHost := client.Clone()
	wrongHost.ServerName = "wrong.test"
	if _, ce := handshake(t, server, wrongHost); ce == nil {
		t.Fatal("client accepted wrong server name")
	}
	foreign, outsider := configPair(t)
	if _, ce := handshake(t, foreign, client); ce == nil {
		t.Fatal("client accepted unrelated CA")
	}
	outsider.RootCAs = client.RootCAs
	if se, _ := handshake(t, server, outsider); se == nil {
		t.Fatal("server accepted unrelated CA")
	}
}

func TestNoOverwrite(t *testing.T) {
	dir := t.TempDir()
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if err := os.WriteFile(filepath.Join(dir, "other"), []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Generate(dir); err != nil {
		t.Fatal(err)
	}
	before := read("server.key")
	if err := Generate(dir); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected collision, got %v", err)
	}
	if !bytes.Equal(before, read("server.key")) || string(read("other")) != "test" {
		t.Fatal("existing file changed")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 6 {
		t.Fatalf("unexpected output (CA key must not be saved): %d files, %v", len(entries), err)
	}
}

func TestPartialCollision(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.key")
	if err := os.WriteFile(path, []byte("preexisting"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Generate(dir); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected collision, got %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "client.key" {
		t.Fatalf("partial creation not rolled back: %v %v", entries, err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "preexisting" {
		t.Fatal("collision changed client.key")
	}
}

func TestInvalidRoot(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Server(dir); err == nil {
		t.Fatal("accepted invalid CA")
	}
	if _, err := Client(dir); err == nil {
		t.Fatal("accepted invalid CA")
	}
}
