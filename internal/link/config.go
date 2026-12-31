// Package link 为不同应用协议共享 QUIC、双向证书与服务名校验。
package link

import (
	"crypto/tls"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
)

// Credentials 只接受一个静态本地证书，避免连接协商时变更主体。
func Credentials(cfg *tls.Config, name, alpn string, server bool) (*tls.Config, error) {
	if !ValidDNS(name) || alpn == "" {
		return nil, errors.New("tern: invalid service DNS name")
	}
	if cfg == nil || len(cfg.Certificates) != 1 || len(cfg.Certificates[0].Certificate) == 0 ||
		cfg.Certificates[0].PrivateKey == nil || cfg.InsecureSkipVerify ||
		cfg.GetConfigForClient != nil || cfg.GetClientCertificate != nil || cfg.GetCertificate != nil {
		return nil, errors.New("tern: require one static certificate and verified TLS")
	}
	c := cfg.Clone()
	c.MinVersion, c.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
	c.SessionTicketsDisabled = true
	c.ClientSessionCache = nil
	c.NextProtos = []string{alpn}
	previous := c.VerifyConnection
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.DidResume || len(cs.VerifiedChains) == 0 || cs.NegotiatedProtocol != alpn || cs.ServerName != name {
			return errors.New("tern: failed peer, SNI or ALPN verification")
		}
		if previous != nil {
			return previous(cs)
		}
		return nil
	}
	if server {
		if c.ClientCAs == nil {
			return nil, errors.New("tern: missing client CA pool")
		}
		c.ClientAuth = tls.RequireAndVerifyClientCert
		c.GetConfigForClient = func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			if hi.ServerName != name {
				return nil, errors.New("tern: unknown server name")
			}
			return nil, nil
		}
	}
	return c, nil
}

func ValidDNS(s string) bool {
	if len(s) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return false
	}
	for _, p := range strings.Split(s, ".") {
		if len(p) < 1 || len(p) > 63 || p[0] == '-' || p[len(p)-1] == '-' {
			return false
		}
		for _, c := range p {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func QUICConfig(server bool) *quic.Config {
	streams := int64(-1)
	if server {
		streams = 32
	}
	return &quic.Config{
		Versions: []quic.Version{quic.Version1}, MaxIncomingStreams: streams,
		MaxIncomingUniStreams: -1, MaxIdleTimeout: 90 * time.Second,
		InitialStreamReceiveWindow: 64 << 10, MaxStreamReceiveWindow: 1 << 20,
		InitialConnectionReceiveWindow: 1 << 20, MaxConnectionReceiveWindow: 8 << 20,
		RequireStreamCreditRelease: server, Allow0RTT: false,
	}
}
