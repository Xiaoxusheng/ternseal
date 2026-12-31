// Package lanpki 提供局域网双向 TLS 身份。每台机器各自生成密钥，
// 只交换公开证书，并通过可信渠道核对 SHA-256 指纹。
package lanpki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const (
	Host       = "server.tern.test"
	ClientName = "client.tern.test"
)

type identity struct {
	role, name string
	usage      x509.ExtKeyUsage
}

var (
	server = identity{"server", Host, x509.ExtKeyUsageServerAuth}
	client = identity{"client", ClientName, x509.ExtKeyUsageClientAuth}
)

// Generate 只生成本机 role 的一对 .crt 和 .key，禁止覆盖。
func Generate(dir, role string) error {
	var id identity
	switch role {
	case "server":
		id = server
	case "client":
		id = client
	default:
		return errors.New("lanpki: role must be server or client")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		Subject:               pkix.Name{CommonName: id.name},
		DNSNames:              []string{id.name},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{id.usage},
	}
	leaf, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("lanpki: create certificate: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	keyPath := filepath.Join(dir, role+".key")
	if err = save(keyPath, "PRIVATE KEY", der); err != nil {
		return err
	}
	if err = save(filepath.Join(dir, role+".crt"), "CERTIFICATE", leaf); err != nil {
		return errors.Join(err, os.Remove(keyPath))
	}
	return nil
}

func save(path, kind string, der []byte) error {
	return saveBlock(path, &pem.Block{Type: kind, Bytes: der})
}

func saveBlock(path string, block *pem.Block) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err = errors.Join(pem.Encode(f, block), f.Sync(), f.Close()); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	return nil
}

func readBlock(path, kind string) (*pem.Block, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const maxPEM = 64 << 10
	raw, err := io.ReadAll(io.LimitReader(f, maxPEM+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxPEM {
		return nil, errors.New("lanpki: public certificate too large")
	}
	raw = bytes.TrimSpace(raw)
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != kind ||
		len(bytes.TrimSpace(rest)) != 0 || !bytes.HasPrefix(raw, []byte("-----BEGIN "+kind+"-----")) ||
		bytes.Count(raw, []byte("-----BEGIN ")) != 1 {
		return nil, fmt.Errorf("lanpki: expected one %s in %s", kind, path)
	}
	return block, nil
}

func public(path string) (*x509.Certificate, error) {
	block, err := readBlock(path, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	if len(block.Headers) != 0 {
		return nil, fmt.Errorf("lanpki: unexpected certificate headers in %s", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

// Fingerprint 返回单张公开证书 DER 的 SHA-256 小写十六进制。
func Fingerprint(path string) (string, error) {
	cert, err := public(path)
	if err != nil {
		return "", err
	}
	return fingerprint(cert.Raw), nil
}

func fingerprint(der []byte) string {
	fp := sha256.Sum256(der)
	return hex.EncodeToString(fp[:])
}

func normalizeFingerprint(s string) (string, error) {
	if len(s) != sha256.Size*2 {
		return "", errors.New("lanpki: expected 64 hexadecimal fingerprint digits")
	}
	fp, err := hex.DecodeString(s)
	if err != nil {
		return "", fmt.Errorf("lanpki: invalid fingerprint: %w", err)
	}
	return hex.EncodeToString(fp), nil
}

// Pair 只导入与独立渠道确认的指纹匹配的对端证书。重复配对不会覆盖已有证书。
func Pair(dir, localRole, peerPath, expectedFingerprint string) error {
	local, peer := server, client
	switch localRole {
	case "client":
		local, peer = client, server
	case "server":
	default:
		return errors.New("lanpki: role must be server or client")
	}
	if _, err := local.keyPair(dir); err != nil {
		return err
	}
	cert, err := peer.verifiedPeer(peerPath, expectedFingerprint)
	if err != nil {
		return err
	}
	// 不重新打开来源文件，写入实际验证过的 DER。
	return save(filepath.Join(dir, "paired-"+peer.role+".crt"), "CERTIFICATE", cert.Raw)
}

func (id identity) verifiedPeer(path, expected string) (*x509.Certificate, error) {
	fp, err := normalizeFingerprint(expected)
	if err != nil {
		return nil, err
	}
	cert, err := id.certificate(path)
	if err != nil {
		return nil, err
	}
	if fp != fingerprint(cert.Raw) {
		return nil, errors.New("lanpki: peer fingerprint mismatch")
	}
	return cert, nil
}

func (id identity) certificate(path string) (*x509.Certificate, error) {
	c, err := public(path)
	if err != nil {
		return nil, err
	}
	return c, id.validate(c)
}

func (id identity) validate(c *x509.Certificate) error {
	key, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() || c.IsCA ||
		!bytes.Equal(c.RawIssuer, c.RawSubject) ||
		!slices.Equal(c.DNSNames, []string{id.name}) ||
		!slices.Equal(c.ExtKeyUsage, []x509.ExtKeyUsage{id.usage}) ||
		len(c.UnknownExtKeyUsage) != 0 || c.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(c.UnhandledCriticalExtensions) != 0 {
		return fmt.Errorf("lanpki: invalid %s identity", id.role)
	}
	if err := c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature); err != nil {
		return fmt.Errorf("lanpki: invalid %s self-signature: %w", id.role, err)
	}
	now := time.Now()
	if now.Before(c.NotBefore) || now.After(c.NotAfter) {
		return fmt.Errorf("lanpki: %s certificate outside validity period", id.role)
	}
	return nil
}

// Server 必须验证已配对的 paired-client.crt 所指定的客户端。
func Server(dir string) (*tls.Config, error) { return config(dir, server, client) }

// Client 连接目标可使用局域网 IP，TLS 服务名固定为 Host。
func Client(dir string) (*tls.Config, error) { return config(dir, client, server) }

func (local identity) readPair(dir string) (tls.Certificate, error) {
	own, err := local.certificate(filepath.Join(dir, local.role+".crt"))
	if err != nil {
		return tls.Certificate{}, err
	}
	key, err := os.ReadFile(filepath.Join(dir, local.role+".key"))
	if err != nil {
		return tls.Certificate{}, err
	}
	pair, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: own.Raw}), key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("lanpki: load %s key: %w", local.role, err)
	}
	return pair, nil
}

func config(dir string, local, peer identity) (*tls.Config, error) {
	pair, err := local.keyPair(dir)
	if err != nil {
		return nil, err
	}
	p, err := peerPath(dir, peer.role)
	if err != nil {
		return nil, err
	}
	cert, err := peer.certificate(p)
	if err != nil {
		return nil, err
	}
	if peer == client && revoked(dir, fingerprint(cert.Raw)) {
		return nil, errors.New("lanpki: revoked identity")
	}
	return pinnedConfig(pair, peer, []*x509.Certificate{cert}), nil
}

// 专用证书池只包含配对的自签叶证书。标准 TLS 验证后再比对整张证书。
func pinnedConfig(pair tls.Certificate, peer identity, certs []*x509.Certificate) *tls.Config {
	pool := x509.NewCertPool()
	for _, cert := range certs {
		pool.AddCert(cert)
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{pair},
		MinVersion:   tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.VerifiedChains) > 0 && len(cs.PeerCertificates) == 1 && slices.ContainsFunc(certs, cs.PeerCertificates[0].Equal) {
				return nil
			}
			return fmt.Errorf("lanpki: unpaired %s certificate", peer.role)
		},
	}
	if peer == client {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = pool
	} else {
		cfg.ServerName = Host
		cfg.RootCAs = pool
	}
	return cfg
}
