package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Xiaoxusheng/ternseal/internal/lanpki"
	"github.com/Xiaoxusheng/ternseal/internal/link"
)

func validateOptions(o options, cmd string, args []string) error {
	server := cmd == "serve" || cmd == "serve-live" || cmd == "serve-files"
	if o.bindIP != "" {
		ip, e := netip.ParseAddr(o.bindIP)
		if e != nil || !o.public || server || ip.Zone() != "" || ip.Is4In6() || (!ip.IsGlobalUnicast() && !ip.IsLoopback()) {
			return errors.New("-bind-ip requires a local unicast IP on a public client")
		}
	}
	if o.allowCIDR != "" {
		p, err := netip.ParsePrefix(o.allowCIDR)
		if err != nil || !o.public || !server || p.Addr().Is4In6() || p != p.Masked() {
			return errors.New("-allow-cidr requires a canonical IP prefix on a public QUIC listener")
		}
	}
	if o.maxDB != 0 && (!o.public || !server || o.maxDB < 1 || o.maxDB > 1<<20) {
		return errors.New("-max-db-mib requires a public server and 1..1048576 MiB")
	}
	if o.reconnect && cmd != "subscribe" && cmd != "chat" && cmd != "watch" {
		return errors.New("-reconnect requires subscribe, chat or watch")
	}
	if o.checkpoint != "" && (!o.reconnect || cmd != "subscribe" || len(args) != 1) {
		return errors.New("-checkpoint requires -reconnect subscribe TOPIC without a cursor")
	}
	if !o.public {
		return validateEndpoint(o.addr, o.role)
	}
	if (server && o.role != "server") || (!server && o.role != "client") {
		return errors.New("-public requires a separate paired identity for this role")
	}
	host, port, err := net.SplitHostPort(o.addr)
	if err != nil {
		return errors.New("expected address:port or [IPv6]:port")
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || (!server && p == 0) {
		return errors.New("invalid port")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() == "" && !ip.Is4In6() && (ip.IsGlobalUnicast() || ip.IsLoopback()) {
			return nil
		}
	} else if !server && link.ValidDNS(strings.ToLower(host)) && strings.Trim(host, "0123456789.") != "" && !strings.Contains(o.addr, "[") {
		return nil
	}
	return errors.New("use a specific unicast IP address, or a DNS name when dialing")
}

func (o options) maxBytes() int64 {
	if !o.public {
		return 0
	}
	if o.maxDB == 0 {
		return 1 << 30
	}
	return o.maxDB << 20
}

func manageIdentity(o options, cmd string, args []string) error {
	if o.role == "" {
		return errors.New("use a paired identity directory")
	}
	switch {
	case cmd == "new-cert" && len(args) == 0:
		path, fp, err := lanpki.NewCredential(o.dir, o.role)
		if err == nil {
			fmt.Println("Public certificate:", path)
			fmt.Println("SHA-256:", fp)
		}
		return err
	case cmd == "activate-cert" && len(args) == 1:
		return lanpki.Activate(o.dir, o.role, args[0])
	case cmd == "replace-peer" && len(args) == 3:
		return lanpki.ReplacePeer(o.dir, o.role, args[0], args[1], args[2])
	case cmd == "revoke-client" && len(args) == 1 && o.role == "server":
		return lanpki.Revoke(o.dir, args[0])
	}
	return errors.New(usage)
}

func (o options) policy(reg *lanpki.Registry) link.PublicOptions {
	return link.PublicOptions{AllowFrom: mustPrefix(o.allowCIDR), TLS: reg.TLS, Active: reg.Active}
}

func mustPrefix(s string) netip.Prefix {
	if s == "" {
		return netip.Prefix{}
	}
	return netip.MustParsePrefix(s)
}

func clientContext(ctx context.Context, o options) context.Context {
	if o.bindIP == "" {
		return ctx
	}
	return link.WithLocalAddr(ctx, netip.MustParseAddr(o.bindIP))
}
