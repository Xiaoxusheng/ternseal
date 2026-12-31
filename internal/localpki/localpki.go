// Package localpki 只为本地演示和集成测试提供独立的双向 TLS 身份。
package localpki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	Host       = "localhost"
	ClientName = "demo.tern.test"
)

// Generate 为本次演示创建独立 CA 和一对身份，证书有效期为 30 天。
// CA 私钥只在签发时使用。目录内已有的证书、密钥及无关文件均不覆盖。
func Generate(dir string) error {
	return GenerateAliases(dir)
}

// GenerateAliases 只给测试服务端证书增加备用 DNS 名，保留原客户端身份。
func GenerateAliases(dir string, aliases ...string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	ca := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "Tern local demo CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(0, 0, 30),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("create demo CA: %w", err)
	}
	// 用已签发的证书作为父证书，包含实际的 SubjectKeyId。
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	files := []material{{"ca.crt", "CERTIFICATE", caDER}}
	for _, spec := range []struct {
		role, name string
		usage      x509.ExtKeyUsage
	}{
		{"server", Host, x509.ExtKeyUsageServerAuth},
		{"client", ClientName, x509.ExtKeyUsageClientAuth},
	} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		leaf := &x509.Certificate{
			Subject:     pkix.Name{CommonName: spec.name},
			DNSNames:    []string{spec.name},
			NotBefore:   ca.NotBefore,
			NotAfter:    ca.NotAfter,
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{spec.usage},
		}
		if spec.role == "server" {
			leaf.DNSNames = append(leaf.DNSNames, aliases...)
		}
		certDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
		if err != nil {
			return fmt.Errorf("create %s certificate: %w", spec.role, err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return err
		}
		files = append(files, material{spec.role + ".crt", "CERTIFICATE", certDER},
			material{spec.role + ".key", "PRIVATE KEY", keyDER})
	}
	return createFiles(dir, files)
}

type material struct {
	name, kind string
	der        []byte
}

func createFiles(dir string, files []material) (err error) {
	// 所有调用都按同一顺序独占创建文件。中途失败只回收本次创建的文件。
	var created []string
	defer func() {
		if err != nil {
			for i := len(created) - 1; i >= 0; i-- {
				err = errors.Join(err, os.Remove(created[i]))
			}
		}
	}()
	for _, item := range files {
		path := filepath.Join(dir, item.name)
		out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		created = append(created, path)
		writeErr := pem.Encode(out, &pem.Block{Type: item.kind, Bytes: item.der})
		if err := errors.Join(writeErr, out.Close()); err != nil {
			return fmt.Errorf("write %s: %w", item.name, err)
		}
	}
	return nil
}

// Client 只信任本次演示的 CA，以 localhost 校验服务端。
func Client(dir string) (*tls.Config, error) {
	cfg, roots, err := load(dir, "client")
	if err != nil {
		return nil, err
	}
	cfg.ServerName = Host
	cfg.RootCAs = roots
	return cfg, nil
}

// Server 要求收到由演示 CA 签发的有效客户端证书。
func Server(dir string) (*tls.Config, error) {
	cfg, roots, err := load(dir, "server")
	if err != nil {
		return nil, err
	}
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	cfg.ClientCAs = roots
	return cfg, nil
}

func load(dir, role string) (*tls.Config, *x509.CertPool, error) {
	ca, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return nil, nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, nil, errors.New("invalid demo ca.crt")
	}
	keypair, err := tls.LoadX509KeyPair(filepath.Join(dir, role+".crt"), filepath.Join(dir, role+".key"))
	if err != nil {
		return nil, nil, fmt.Errorf("load %s identity: %w", role, err)
	}
	return &tls.Config{
		Certificates:           []tls.Certificate{keypair},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	}, roots, nil
}
