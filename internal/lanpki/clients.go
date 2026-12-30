package lanpki

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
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
	ReadOnly  = "read-only"
	ReadWrite = "read-write"

	maxClients = 16 // 包括主客户端
	clientDir  = "paired-clients"
	clientPEM  = "TERN LAN CLIENT"
)

// Clients 与本次启动的 TLS 信任池使用同一批证书，启动后只读。
type Clients []Grant

type Grant struct {
	Fingerprint string
	Mode        string
	Primary     bool
	cert        *x509.Certificate
	principal   string
}

// Principal 只接受精确匹配的证书。各客户端的 DNS 名相同，不能用来区分主体。
func (clients Clients) Principal(peer *x509.Certificate) string {
	for _, g := range clients {
		if g.cert.Equal(peer) {
			return g.principal
		}
	}
	return ""
}

// Access 在请求和事务授权时重新检查证书有效期，空字符串表示拒绝。
func (clients Clients) Access(principal string) string {
	now := time.Now()
	for _, g := range clients {
		if g.principal == principal && !now.Before(g.cert.NotBefore) && !now.After(g.cert.NotAfter) {
			return g.Mode
		}
	}
	return ""
}

func (clients Clients) hasKey(cert *x509.Certificate) bool {
	return slices.ContainsFunc(clients, func(g Grant) bool {
		return bytes.Equal(g.cert.RawSubjectPublicKeyInfo, cert.RawSubjectPublicKeyInfo)
	})
}

// PairClient 只向已有的主配对显式添加独立客户端。每个指纹独占一个文件，禁止覆盖或提权。
func PairClient(dir, mode, peerPath, expectedFingerprint string) error {
	if mode != ReadOnly && mode != ReadWrite {
		return errors.New("lanpki: expected read-only or read-write")
	}
	pair, clients, err := loadClients(dir)
	if err != nil {
		return err
	}
	if len(clients) >= maxClients {
		return fmt.Errorf("lanpki: limit of %d clients reached", maxClients)
	}
	cert, err := client.verifiedPeer(peerPath, expectedFingerprint)
	if err != nil {
		return err
	}
	if clients.hasKey(cert) {
		return errors.New("lanpki: client key already paired")
	}
	path := filepath.Join(dir, clientDir)
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	return saveBlock(filepath.Join(path, fingerprint(cert.Raw)+".pem"), &pem.Block{
		Type: clientPEM, Bytes: cert.Raw,
		Headers: map[string]string{
			"Access":  mode,
			"Server":  fingerprint(pair.Certificate[0]),
			"Primary": clients[0].Fingerprint,
		},
	})
}

// UnpairClient 只删除额外配对，过期或损坏的配对也能按完整指纹移除。
func UnpairClient(dir, fingerprint string) error {
	fp, err := normalizeFingerprint(fingerprint)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, clientDir)
	if err := checkClientDir(path); err != nil {
		return err
	}
	file := filepath.Join(path, fp+".pem")
	info, err := os.Lstat(file)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("lanpki: expected a regular client file")
	}
	return os.Remove(file)
}

func checkClientDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("lanpki: expected a private directory at %s", path)
	}
	return nil
}

func loadClients(dir string) (tls.Certificate, Clients, error) {
	pair, err := server.keyPair(dir)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	primary, err := client.certificate(filepath.Join(dir, "paired-client.crt"))
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	// 旧版回执以固定主体存储，只有主配对保留这个名字。
	clients := Clients{{Fingerprint: fingerprint(primary.Raw), Mode: ReadWrite, Primary: true, cert: primary, principal: ClientName}}
	path := filepath.Join(dir, clientDir)
	if err := checkClientDir(path); errors.Is(err, os.ErrNotExist) {
		return pair, clients, nil
	} else if err != nil {
		return tls.Certificate{}, nil, err
	}
	d, err := os.Open(path)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	defer d.Close()
	entries, err := d.ReadDir(maxClients)
	if err != nil && !errors.Is(err, io.EOF) {
		return tls.Certificate{}, nil, err
	}
	if len(entries) >= maxClients {
		return tls.Certificate{}, nil, fmt.Errorf("lanpki: limit of %d clients exceeded", maxClients)
	}
	serverFP := fingerprint(pair.Certificate[0])
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			return tls.Certificate{}, nil, fmt.Errorf("lanpki: unexpected client entry %s", entry.Name())
		}
		g, err := loadGrant(filepath.Join(path, entry.Name()), serverFP, clients[0].Fingerprint)
		if err != nil {
			return tls.Certificate{}, nil, fmt.Errorf("lanpki: client %s: %w", entry.Name(), err)
		}
		if clients.hasKey(g.cert) {
			return tls.Certificate{}, nil, errors.New("lanpki: duplicate client key")
		}
		clients = append(clients, g)
	}
	return pair, clients, nil
}

func loadGrant(path, serverFP, primaryFP string) (Grant, error) {
	block, err := readBlock(path, clientPEM)
	if err != nil {
		return Grant{}, err
	}
	mode := block.Headers["Access"]
	if len(block.Headers) != 3 || block.Headers["Server"] != serverFP || block.Headers["Primary"] != primaryFP ||
		(mode != ReadOnly && mode != ReadWrite) {
		return Grant{}, errors.New("invalid access or pairing group")
	}
	fp := fingerprint(block.Bytes)
	if filepath.Base(path) != fp+".pem" {
		return Grant{}, errors.New("certificate fingerprint mismatch")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return Grant{}, err
	}
	if err := client.validate(cert); err != nil {
		return Grant{}, err
	}
	return Grant{Fingerprint: fp, Mode: mode, cert: cert, principal: "sha256:" + fp}, nil
}

// ServerWithClients 使用主配对及显式授权的额外客户端创建一次启动的权限快照。
func ServerWithClients(dir string) (*tls.Config, Clients, error) {
	pair, clients, err := loadClients(dir)
	if err != nil {
		return nil, nil, err
	}
	certs := make([]*x509.Certificate, len(clients))
	for i, g := range clients {
		certs[i] = g.cert
	}
	return pinnedConfig(pair, client, certs), clients, nil
}
