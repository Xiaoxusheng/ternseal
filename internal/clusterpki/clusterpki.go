// Package clusterpki 为固定的三台节点和一个应用客户端生成独立的试验身份。
// 应用和 Raft 各有自己的信任根。两个 CA 私钥都只在初始化时存在于内存中。
package clusterpki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const (
	Host       = "cluster.tern.test"
	ClientName = "client.cluster.tern.test"
)

var nodes = []string{"n1", "n2", "n3"}

// PeerName 返回节点间 TLS 握手所需的 DNS 名。非法成员没有服务名。
func PeerName(id string) string {
	if !slices.Contains(nodes, id) {
		return ""
	}
	return id + ".raft.tern.test"
}

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newAuthority(name, cluster string, now time.Time) (authority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return authority{}, err
	}
	t := &x509.Certificate{
		Subject:   pkix.Name{CommonName: name, SerialNumber: cluster},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(1, 0, 0),
		BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign,
	}
	raw, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return authority{}, err
	}
	cert, err := x509.ParseCertificate(raw)
	return authority{cert, key}, err
}

type role struct {
	ca, file, name string
	usage          []x509.ExtKeyUsage
}

func (r role) matches(leaf *x509.Certificate) bool {
	return leaf != nil && !leaf.IsCA && slices.Equal(leaf.DNSNames, []string{r.name}) &&
		slices.Equal(leaf.ExtKeyUsage, r.usage)
}

var (
	server = role{"app-ca.crt", "server", Host, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	client = role{"app-ca.crt", "client", ClientName, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
)

func peer(id string) role {
	return role{"peer-ca.crt", "peer", PeerName(id), []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
}

// Generate 仅在已存在的空目录内创建 n1、n2、n3 与 client。出错时只撤销自己创建的文件。
func Generate(root string) (err error) {
	info, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("tern: expected a private cluster directory")
	}
	dir, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	entries, err := fs.ReadDir(dir.FS(), ".")
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		return os.ErrExist
	}
	cluster, now := rand.Text(), time.Now()
	app, err := newAuthority("Tern application CA", cluster, now)
	if err != nil {
		return err
	}
	raft, err := newAuthority("Tern peer CA", cluster, now)
	if err != nil {
		return err
	}
	var created []string
	defer func() {
		if err != nil {
			for _, name := range slices.Backward(created) {
				err = errors.Join(err, dir.Remove(name))
			}
		}
	}()
	save := func(name, kind string, data []byte) error {
		f, e := dir.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		created = append(created, name)
		return errors.Join(pem.Encode(f, &pem.Block{Type: kind, Bytes: data}), f.Sync(), f.Close())
	}
	issue := func(id string, ca authority, r role) error {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			return e
		}
		cert := &x509.Certificate{
			Subject: pkix.Name{CommonName: r.name, SerialNumber: id}, DNSNames: []string{r.name},
			NotBefore: ca.cert.NotBefore, NotAfter: ca.cert.NotAfter,
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: r.usage,
		}
		leaf, e := x509.CreateCertificate(rand.Reader, cert, ca.cert, &key.PublicKey, ca.key)
		if e != nil {
			return e
		}
		der, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			return e
		}
		if e = save(filepath.Join(id, r.ca), "CERTIFICATE", ca.cert.Raw); e != nil {
			return e
		}
		if e = save(filepath.Join(id, r.file+".crt"), "CERTIFICATE", leaf); e != nil {
			return e
		}
		return save(filepath.Join(id, r.file+".key"), "PRIVATE KEY", der)
	}
	for _, id := range slices.Concat(nodes, []string{"client"}) {
		if err = dir.Mkdir(id, 0700); err != nil {
			return err
		}
		created = append(created, id)
		if id == "client" {
			return issue(id, app, client)
		}
		if err = issue(id, app, server); err != nil {
			return err
		}
		if err = issue(id, raft, peer(id)); err != nil {
			return err
		}
	}
	return nil
}

var invalid = errors.New("tern: invalid cluster credentials")

// 只读取专用目录中一份证书或密钥。拒绝额外根、链、符号链接和未预期的文件类型。
func read(dir *os.Root, name, kind string) ([]byte, error) {
	info, err := dir.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 64<<10 {
		return nil, invalid
	}
	data, err := dir.ReadFile(name)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != kind || len(rest) != 0 || len(block.Headers) != 0 ||
		!bytes.HasPrefix(data, []byte("-----BEGIN "+kind+"-----")) || bytes.Count(data, []byte("-----BEGIN ")) != 1 {
		return nil, invalid
	}
	return block.Bytes, nil
}

type identity struct {
	pair    tls.Certificate
	roots   *x509.CertPool
	cluster string
}

func load(dir string, r role) (identity, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return identity{}, err
	}
	defer root.Close()
	raw, err := read(root, r.ca, "CERTIFICATE")
	if err != nil {
		return identity{}, err
	}
	ca, err := x509.ParseCertificate(raw)
	if err != nil || !ca.IsCA || ca.Subject.SerialNumber == "" || ca.CheckSignatureFrom(ca) != nil {
		return identity{}, invalid
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	cert, err := read(root, r.file+".crt", "CERTIFICATE")
	if err != nil {
		return identity{}, err
	}
	private, err := read(root, r.file+".key", "PRIVATE KEY")
	if err != nil {
		return identity{}, err
	}
	pair, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
	if err != nil {
		return identity{}, err
	}
	leaf, err := x509.ParseCertificate(cert)
	if err != nil || !r.matches(leaf) {
		return identity{}, invalid
	}
	for _, usage := range r.usage {
		if _, err = leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: r.name, KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
			return identity{}, err
		}
	}
	pair.Leaf = leaf
	return identity{pair, pool, ca.Subject.SerialNumber}, nil
}

func (i identity) config() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		SessionTicketsDisabled: true, Certificates: []tls.Certificate{i.pair},
	}
}

// 在 Go 验证证书链后再检查固定的角色、成员 ID 和用途。拒绝以其他通道的身份接入。
func verifiedLeaf(cs tls.ConnectionState) (*x509.Certificate, error) {
	if cs.DidResume || len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) != 1 || cs.PeerCertificates[0] == nil {
		return nil, invalid
	}
	return cs.PeerCertificates[0], nil
}

// Server 要求独立的应用客户端证书，保留 Tern 对 SNI 与 ALPN 的校验。
func Server(dir string) (*tls.Config, error) {
	local, err := load(dir, server)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(nodes, local.pair.Leaf.Subject.SerialNumber) {
		return nil, invalid
	}
	cfg := local.config()
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	cfg.ClientCAs = local.roots
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		leaf, err := verifiedLeaf(cs)
		if err != nil || !client.matches(leaf) || leaf.Subject.SerialNumber != "client" {
			return invalid
		}
		return nil
	}
	return cfg, nil
}

// Client 对所有已配置的应用入口使用相同的服务名和本集群的应用信任根。
func Client(dir string) (*tls.Config, error) {
	local, err := load(dir, client)
	if err != nil {
		return nil, err
	}
	if local.pair.Leaf.Subject.SerialNumber != "client" {
		return nil, invalid
	}
	cfg := local.config()
	cfg.ServerName = Host
	cfg.RootCAs = local.roots
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		leaf, err := verifiedLeaf(cs)
		if err != nil || !server.matches(leaf) || !slices.Contains(nodes, leaf.Subject.SerialNumber) {
			return invalid
		}
		return nil
	}
	return cfg, nil
}

// Peer 为本地 Raft 成员准备双向 TLS。外拨时须克隆配置并将 ServerName 设为目标节点的 PeerName。
func Peer(dir, id string) (*tls.Config, error) {
	name := PeerName(id)
	if name == "" {
		return nil, invalid
	}
	local, err := load(dir, peer(id))
	if err != nil {
		return nil, err
	}
	app, err := load(dir, server)
	if err != nil {
		return nil, err
	}
	if app.cluster != local.cluster || app.pair.Leaf.Subject.SerialNumber != id || local.pair.Leaf.Subject.SerialNumber != id {
		return nil, invalid
	}
	cfg := local.config()
	cfg.RootCAs = local.roots
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	cfg.ClientCAs = local.roots
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if hello.ServerName != name {
			return nil, invalid
		}
		return nil, nil
	}
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		remote, err := verifiedLeaf(cs)
		if err != nil {
			return invalid
		}
		other := peer(remote.Subject.SerialNumber)
		if other.name == "" || other.name == name || !other.matches(remote) {
			return invalid
		}
		return nil
	}
	return cfg, nil
}
