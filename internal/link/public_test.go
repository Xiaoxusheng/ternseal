package link

import (
	"crypto/sha256"
	"crypto/x509"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestPublicAdmission(t *testing.T) {
	now := time.Unix(123, 0)
	g := &Guard{origins: make(map[netip.Addr]*bucket), peers: make(map[[32]byte]*quota)}
	addr := func(s string) *net.UDPAddr {
		return net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(s), 1234))
	}
	g.opts.AllowFrom = netip.MustParsePrefix("2001:db8::/32")
	if g.admit(addr("127.0.0.1"), now) {
		t.Fatal("outside prefix")
	}
	for i := 0; i < 16; i++ {
		if !g.admit(addr("2001:db8::1"), now) {
			t.Fatal(i)
		}
	}
	if g.admit(addr("2001:db8::2"), now) {
		t.Fatal("per-prefix budget escaped")
	}
	if !g.admit(addr("2001:db8:1::2"), now) {
		t.Fatal("unrelated prefix limited")
	}
	if !g.admit(addr("2001:db8::2"), now.Add(125*time.Millisecond)) {
		t.Fatal("budget failed to replenish")
	}
	cert := &x509.Certificate{Raw: []byte("test-peer")}
	key := sha256.Sum256(cert.Raw)
	for i := 0; i < 12; i++ {
		if g.acquire(key, now) == nil {
			t.Fatal(i)
		}
	}
	if g.acquire(key, now) != nil {
		t.Fatal("excess concurrent connections")
	}
	if !g.Allow(cert, 16<<20) || g.Allow(cert, 17<<20) {
		t.Fatal("byte budget")
	}
	if !g.Allow(cert, -1) {
		t.Fatal("independent stream budget")
	}
	if g.Allow(&x509.Certificate{}, 1) {
		t.Fatal("untracked identity")
	}
}
func TestPublicDialFamilies(t *testing.T) {
	parse := netip.MustParseAddr
	v4, v6 := parse("127.0.0.1"), parse("::1")
	ips := []netip.Addr{parse("::"), parse("::ffff:127.0.0.1"), v6, v6, parse("2001:db8::2"), parse("2001:db8::3"), parse("2001:db8::4"), v4}
	got := candidates(ips)
	if len(got) != 4 || got[0] != v6 || got[1] != v4 || got[2] != ips[4] {
		t.Fatal(got)
	}
}
