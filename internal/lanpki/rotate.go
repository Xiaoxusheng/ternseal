package lanpki

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// 原身份的公开证书继续作为存储域标识，活跃私钥由独立指针切换。
// 管理命令须由同一个受信任的操作员串行执行。
func sides(role string) (identity, identity, error) {
	switch role {
	case "server":
		return server, client, nil
	case "client":
		return client, server, nil
	}
	return identity{}, identity{}, errors.New("lanpki: no local role")
}

// NewCredential 生成待激活的独立密钥对，仅返回公开证书的路径和指纹。
func NewCredential(dir, role string) (string, string, error) {
	own, _, err := sides(role)
	if err != nil {
		return "", "", err
	}
	if _, err = public(filepath.Join(dir, own.role+".crt")); err != nil {
		return "", "", err
	}
	base := filepath.Join(dir, "credentials")
	if err = os.MkdirAll(base, 0700); err != nil {
		return "", "", err
	}
	temp, err := os.MkdirTemp(base, "new-")
	if err != nil {
		return "", "", err
	}
	if err = Generate(temp, role); err != nil {
		return "", "", err
	}
	name := role + ".crt"
	fp, err := Fingerprint(filepath.Join(temp, name))
	if err != nil {
		return "", "", err
	}
	dest := filepath.Join(base, fp)
	if err = os.Rename(temp, dest); err != nil {
		return "", "", err
	}
	return filepath.Join(dest, name), fp, nil
}

func replaceFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".change-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func ActivePath(dir, role string) (string, error) {
	_, _, err := sides(role)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(filepath.Join(dir, "active-"+role))
	if errors.Is(err, os.ErrNotExist) {
		return filepath.Join(dir, role+".crt"), nil
	}
	if err != nil {
		return "", err
	}
	fp, err := normalizeFingerprint(string(b))
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, "credentials", fp, role+".crt")
	if got, err := Fingerprint(path); err != nil || fp != got {
		return "", errors.New("lanpki: active certificate mismatch")
	}
	return path, nil
}

func Activate(dir, role, expected string) error {
	own, _, err := sides(role)
	if err != nil {
		return err
	}
	fp, err := normalizeFingerprint(expected)
	if err != nil {
		return err
	}
	cfg, err := own.readPair(filepath.Join(dir, "credentials", fp))
	if err != nil {
		return err
	}
	if fingerprint(cfg.Certificate[0]) != fp {
		return errors.New("lanpki: staged certificate mismatch")
	}
	return replaceFile(filepath.Join(dir, "active-"+role), []byte(fp))
}

func peerPath(dir, role string) (string, error) {
	p := filepath.Join(dir, "trusted-"+role+".crt")
	_, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return filepath.Join(dir, "paired-"+role+".crt"), nil
	}
	return p, err
}

// ReplacePeer 显式更换主配对。主客户端保留原有的操作主体，不能用来接纳不同用户。
func ReplacePeer(dir, role, old, path, expected string) error {
	_, peer, err := sides(role)
	if err != nil {
		return err
	}
	fp, err := normalizeFingerprint(old)
	if err != nil {
		return err
	}
	current, err := peerPath(dir, peer.role)
	if err != nil {
		return err
	}
	if actual, err := Fingerprint(current); err != nil || actual != fp {
		return errors.New("lanpki: previous peer mismatch")
	}
	next, err := peer.verifiedPeer(path, expected)
	if err != nil {
		return err
	}
	nextFP := fingerprint(next.Raw)
	if fp == nextFP {
		return errors.New("lanpki: unchanged peer")
	}
	if role == "server" {
		if revoked(dir, nextFP) {
			return errors.New("lanpki: revoked identity")
		}
		if _, err = os.Lstat(filepath.Join(dir, clientDir, nextFP+".pem")); !errors.Is(err, os.ErrNotExist) {
			return errors.New("lanpki: remove additional pairing first")
		}
	}
	return replaceFile(filepath.Join(dir, "trusted-"+peer.role+".crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: next.Raw}))
}

// Revoke 持久拒绝这个证书，即使仍保留其原始配对文件。
func Revoke(dir, expected string) error {
	fp, err := normalizeFingerprint(expected)
	if err != nil {
		return err
	}
	folder := filepath.Join(dir, "revoked")
	if err = os.MkdirAll(folder, 0700); err != nil {
		return err
	}
	return replaceFile(filepath.Join(folder, fp), []byte("revoked\n"))
}

func revoked(dir, fp string) bool {
	_, err := os.Lstat(filepath.Join(dir, "revoked", fp))
	return !errors.Is(err, os.ErrNotExist)
}

// Registry 仅供显式启用的公网监听器使用。读取失败时丢弃旧授权并拒绝操作。
// 新握手、活跃流和闲置连接复查共享不可变快照。
type Registry struct {
	mu      sync.Mutex
	dir     string
	next    time.Time
	cfg     *tls.Config
	clients Clients
	err     error
}

func NewRegistry(dir string) *Registry { return &Registry{dir: dir} }

func (r *Registry) snapshot() (*tls.Config, Clients, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if !now.Before(r.next) {
		r.cfg, r.clients, r.err = ServerWithClients(r.dir)
		r.next = now.Add(time.Second)
	}
	return r.cfg, r.clients, r.err
}

func (r *Registry) TLS() (*tls.Config, error) { cfg, _, err := r.snapshot(); return cfg, err }

func (r *Registry) Principal(peer *x509.Certificate) string {
	_, clients, _ := r.snapshot()
	return clients.Principal(peer)
}

func (r *Registry) Access(id string) string { _, clients, _ := r.snapshot(); return clients.Access(id) }

func (r *Registry) Active(peer *x509.Certificate) bool {
	_, clients, _ := r.snapshot()
	return clients.Access(clients.Principal(peer)) != ""
}

func (id identity) keyPair(dir string) (tls.Certificate, error) {
	path, err := ActivePath(dir, id.role)
	if err != nil {
		return tls.Certificate{}, err
	}
	pair, err := id.readPair(filepath.Dir(path))
	if err != nil {
		return tls.Certificate{}, err
	}
	if filepath.Dir(path) != filepath.Clean(dir) && fingerprint(pair.Certificate[0]) != filepath.Base(filepath.Dir(path)) {
		return tls.Certificate{}, errors.New("lanpki: changed active certificate")
	}
	return pair, nil
}
