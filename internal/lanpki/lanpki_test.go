package lanpki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func exchange(t *testing.T) (string, string) {
	t.Helper()
	s, c := t.TempDir(), t.TempDir()
	for dir, role := range map[string]string{s: "server", c: "client"} {
		if err := Generate(dir, role); err != nil {
			t.Fatal(err)
		}
		files, err := os.ReadDir(dir)
		if err != nil || len(files) != 2 || files[0].Name() != role+".crt" || files[1].Name() != role+".key" {
			t.Fatal(files, err)
		}
	}
	if _, err := Server(s); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing peer: %v", err)
	}
	if _, err := Client(c); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing peer: %v", err)
	}
	for _, x := range []struct{ from, to, name string }{{s, c, "server.crt"}, {c, s, "client.crt"}} {
		src, dest := filepath.Join(x.from, x.name), filepath.Join(x.to, "paired-"+x.name)
		fp, err := Fingerprint(src)
		if err != nil {
			t.Fatal(err)
		}
		role := "server"
		if x.to == c {
			role = "client"
		}
		if err = Pair(x.to, role, src, strings.ToUpper(fp)); err != nil {
			t.Fatal(err)
		}
		if err = Pair(x.to, role, src, fp); !errors.Is(err, os.ErrExist) {
			t.Fatalf("pair overwrote existing certificate: %v", err)
		}
		crt, err := public(src)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(crt.Raw)
		if fp, err := Fingerprint(dest); err != nil || fp != hex.EncodeToString(sum[:]) {
			t.Fatalf("unexpected fingerprint %q, %v", fp, err)
		}
		if crt.IsCA || time.Until(crt.NotAfter) < 364*24*time.Hour {
			t.Fatal("invalid leaf")
		}
	}
	return s, c
}

func handshake(t *testing.T, sc, cc *tls.Config) (error, error) {
	t.Helper()
	l, r := net.Pipe()
	until := time.Now().Add(4 * time.Second)
	if err := l.SetDeadline(until); err != nil {
		t.Fatal(err)
	}
	if err := r.SetDeadline(until); err != nil {
		t.Fatal(err)
	}
	res := make(chan error, 1)
	go func() {
		res <- tls.Server(l, sc).Handshake()
		l.Close()
	}()
	err := tls.Client(r, cc).Handshake()
	r.Close()
	return <-res, err
}

func TestPairedHandshake(t *testing.T) {
	s, c := exchange(t)
	sc, err := Server(s)
	if err != nil {
		t.Fatal(err)
	}
	cc, err := Client(c)
	if err != nil {
		t.Fatal(err)
	}
	if sc.ClientAuth != tls.RequireAndVerifyClientCert || cc.ServerName != Host || cc.InsecureSkipVerify {
		t.Fatal("wrong TLS policy")
	}
	for _, cfg := range []*tls.Config{sc, cc} {
		if cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13 || !cfg.SessionTicketsDisabled {
			t.Fatal("TLS configuration")
		}
	}
	if se, ce := handshake(t, sc, cc); se != nil || ce != nil {
		t.Fatal(se, ce)
	}
	missing := cc.Clone()
	missing.Certificates = nil
	if se, _ := handshake(t, sc, missing); se == nil {
		t.Fatal("accepted anonymous client")
	}
	wrong := cc.Clone()
	wrong.ServerName = "wrong.tern.test"
	if _, ce := handshake(t, sc, wrong); ce == nil {
		t.Fatal("accepted wrong DNS name")
	}

	// 使用相同的 DNS 名，但完全独立的另一对身份。
	s2, c2 := exchange(t)
	sc2, err := Server(s2)
	if err != nil {
		t.Fatal(err)
	}
	cc2, err := Client(c2)
	if err != nil {
		t.Fatal(err)
	}
	badServer := sc.Clone()
	badServer.Certificates = sc2.Certificates
	if _, ce := handshake(t, badServer, cc); ce == nil {
		t.Fatal("accepted unrelated server")
	}
	badClient := cc.Clone()
	badClient.Certificates = cc2.Certificates
	if se, _ := handshake(t, sc, badClient); se == nil {
		t.Fatal("accepted unrelated client")
	}
	// 即使应用意外拓宽信任池，固定的证书校验也必须独立生效。
	expanded := cc.Clone()
	expanded.RootCAs = x509.NewCertPool()
	foreign, err := public(filepath.Join(s2, "server.crt"))
	if err != nil {
		t.Fatal(err)
	}
	expanded.RootCAs.AddCert(foreign)
	if _, ce := handshake(t, badServer, expanded); ce == nil {
		t.Fatal("pin did not reject unrelated certificate")
	}
}

func TestRejectConflictAndWrongCertificate(t *testing.T) {
	d := t.TempDir()
	if err := Generate(d, "../../invalid"); err == nil {
		t.Fatal("invalid role")
	}
	path := filepath.Join(d, "server.crt")
	if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Generate(d, "server"); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(d, "server.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("partial generation")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "keep" {
		t.Fatal("overwrote existing cert")
	}
	if _, err := Fingerprint(path); err == nil {
		t.Fatal("accepted malformed PEM")
	}

	s, c := exchange(t)
	if err := Generate(c, "client"); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if _, err := Fingerprint(filepath.Join(c, "client.key")); err == nil {
		t.Fatal("accepted private key")
	}
	raw, err := os.ReadFile(filepath.Join(c, "paired-server.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(s, "paired-client.crt"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Server(s); err == nil {
		t.Fatal("wrong peer role")
	}
	if err = os.WriteFile(path, bytes.Repeat(raw, 2), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Fingerprint(path); err == nil {
		t.Fatal("accepted certificate bundle")
	}
}

func TestPairRejectsInvalidInput(t *testing.T) {
	s, c := t.TempDir(), t.TempDir()
	if err := Generate(s, "server"); err != nil {
		t.Fatal(err)
	}
	if err := Generate(c, "client"); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(c, "client.crt")
	fp, err := Fingerprint(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", strings.Repeat("a", 64), strings.Repeat("Z", 64)} {
		if err = Pair(s, "server", src, bad); err == nil {
			t.Fatal("accepted unknown fingerprint")
		}
	}
	if err = Pair(s, "invalid", src, fp); err == nil {
		t.Fatal("accepted invalid role")
	}
	if err = Pair(t.TempDir(), "server", src, fp); err == nil {
		t.Fatal("accepted uninitialized local identity")
	}
	own := filepath.Join(s, "server.crt")
	ownFP, err := Fingerprint(own)
	if err != nil {
		t.Fatal(err)
	}
	if err = Pair(s, "server", own, ownFP); err == nil {
		t.Fatal("accepted own role as peer")
	}
	tmpl, err := public(src)
	if err != nil {
		t.Fatal(err)
	}
	tmpl.NotBefore = time.Now().Add(-2 * time.Hour)
	tmpl.NotAfter = time.Now().Add(-time.Hour)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl.PublicKey = &key.PublicKey
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	expired := filepath.Join(c, "expired.crt")
	if err = save(expired, "CERTIFICATE", der); err != nil {
		t.Fatal(err)
	}
	stale, err := Fingerprint(expired)
	if err != nil {
		t.Fatal(err)
	}
	if err = Pair(s, "server", expired, stale); err == nil || !strings.Contains(err.Error(), "validity") {
		t.Fatal("expected expired error", err)
	}
	if _, err = os.Stat(filepath.Join(s, "paired-client.crt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stored unverified certificate")
	}
	copyPath := filepath.Join(c, "arbitrary-public-name")
	if err = save(copyPath, "CERTIFICATE", tmpl.Raw); err != nil {
		t.Fatal(err)
	}
	if err = Pair(s, "server", copyPath, fp); err != nil {
		t.Fatal(err)
	}
	if got, e := Fingerprint(filepath.Join(s, "paired-client.crt")); e != nil || got != fp {
		t.Fatal(got, e)
	}
}
