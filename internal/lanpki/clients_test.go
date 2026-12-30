package lanpki

import (
	"bytes"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func clientCert(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	if err := Generate(dir, "client"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "client.crt")
	fp, err := Fingerprint(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, fp
}

func TestGroupPinsAndPrivileges(t *testing.T) {
	s, c := exchange(t)
	path, fp := clientCert(t)
	primaryPath := filepath.Join(c, "client.crt")
	primaryFP, err := Fingerprint(primaryPath)
	if err != nil {
		t.Fatal(err)
	}
	serverPath := filepath.Join(s, "server.crt")
	serverFP, err := Fingerprint(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][3]string{
		{"", path, fp}, {"admin", path, fp}, {ReadOnly, path, primaryFP},
		{ReadOnly, primaryPath, primaryFP}, {ReadWrite, serverPath, serverFP},
	} {
		if err := PairClient(s, bad[0], bad[1], bad[2]); err == nil {
			t.Fatalf("accepted invalid pairing with mode %q", bad[0])
		}
	}
	if err := PairClient(s, ReadOnly, path, strings.ToUpper(fp)); err != nil {
		t.Fatal(err)
	}
	if err := PairClient(s, ReadWrite, path, fp); err == nil {
		t.Fatal("upgraded existing read-only client")
	}
	if err := UnpairClient(s, "../"+fp); err == nil {
		t.Fatal("accepted path as fingerprint")
	}
	sc, grants, err := ServerWithClients(s)
	if err != nil {
		t.Fatal(err)
	}
	if len(grants) != 2 || !grants[0].Primary || grants[0].Fingerprint != primaryFP ||
		grants[1].Primary || grants[1].Fingerprint != fp {
		t.Fatal("wrong pairing snapshot")
	}
	reader, err := public(path)
	if err != nil {
		t.Fatal(err)
	}
	id := grants.Principal(reader)
	if id != "sha256:"+fp || grants.Access(id) != ReadOnly || grants.Access(ClientName) != ReadWrite || grants.Access("") != "" {
		t.Fatal("wrong access mapping")
	}
	d := filepath.Dir(path)
	if err := Pair(d, "client", serverPath, serverFP); err != nil {
		t.Fatal(err)
	}
	cc, err := Client(d)
	if err != nil {
		t.Fatal(err)
	}
	if se, ce := handshake(t, sc, cc); se != nil || ce != nil {
		t.Fatal(se, ce)
	}
	original, err := Server(s)
	if err != nil {
		t.Fatal(err)
	}
	if se, _ := handshake(t, original, cc); se == nil {
		t.Fatal("single-peer server implicitly shared")
	}
	if err := UnpairClient(s, strings.ToUpper(fp)); err != nil {
		t.Fatal(err)
	}
	after, remaining, err := ServerWithClients(s)
	if err != nil || len(remaining) != 1 || remaining.Principal(reader) != "" || remaining.Access(id) != "" {
		t.Fatal("old grant still present after restart", err)
	}
	// 误扩信任池时，精确证书匹配仍须拒绝同名的已撤销客户端。
	after.ClientCAs.AddCert(reader)
	if se, _ := handshake(t, after, cc); se == nil {
		t.Fatal("same DNS name bypassed revocation")
	}
	if grants.Access(id) != ReadOnly {
		t.Fatal("unexpected hot reload")
	}
	expired := &x509.Certificate{NotAfter: time.Now().Add(-time.Hour)}
	if (Clients{{principal: id, cert: expired, Mode: ReadWrite}}).Access(id) != "" {
		t.Fatal("authorized expired identity")
	}
}

func TestGroupConfigFailsClosed(t *testing.T) {
	s, _ := exchange(t)
	path, fp := clientCert(t)
	if err := PairClient(s, ReadOnly, path, fp); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(s, clientDir, fp+".pem")
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		bytes.Replace(data, []byte(ReadOnly), []byte("admin"), 1),
		bytes.Replace(data, []byte("Primary: "), []byte("Primary: 0"), 1),
		bytes.Replace(data, []byte("Server: "), []byte("Server: 0"), 1),
		bytes.Repeat(data, 2),
	} {
		if err := os.WriteFile(file, bad, 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ServerWithClients(s); err == nil {
			t.Fatal("accepted damaged grant")
		}
	}
	if err := UnpairClient(s, fp); err != nil {
		t.Fatal(err)
	}
	wrongName := filepath.Join(s, clientDir, strings.Repeat("a", 64)+".pem")
	if err := os.WriteFile(wrongName, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ServerWithClients(s); err == nil {
		t.Fatal("accepted mismatched client fingerprint")
	}
}

func TestGroupLimit(t *testing.T) {
	s, _ := exchange(t)
	for i := 1; i < maxClients; i++ {
		path, fp := clientCert(t)
		if err := PairClient(s, ReadOnly, path, fp); err != nil {
			t.Fatal(i, err)
		}
	}
	path, fp := clientCert(t)
	if err := PairClient(s, ReadOnly, path, fp); err == nil {
		t.Fatal("added client beyond limit")
	}
	if _, clients, err := ServerWithClients(s); err != nil || len(clients) != maxClients {
		t.Fatal(len(clients), err)
	}
	if err := os.WriteFile(filepath.Join(s, clientDir, fp+".pem"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ServerWithClients(s); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatal("did not reject excess entries", err)
	}
}
