package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Xiaoxusheng/ternseal/internal/lanpki"
)

// 仅在显式生成独立身份后开放私网地址。旧演示目录始终限定回环。
func validateEndpoint(addr, role string) error {
	endpoint, err := netip.ParseAddrPort(addr)
	if err != nil {
		return errors.New("use an explicit IP:port, for example 192.168.1.20:7443")
	}
	ip := endpoint.Addr()
	if ip.Zone() != "" || ip.Is4In6() {
		return errors.New("use a native IPv4 or IPv6 address without a zone")
	}
	if ip.IsLoopback() {
		return nil
	}
	if !ip.IsPrivate() {
		return errors.New("use a specific private LAN IP, wildcard and public addresses are disabled")
	}
	if role != "server" && role != "client" {
		return errors.New("LAN requires init-server or init-client in a separate directory")
	}
	return nil
}

func readRole(dir string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "lan-role"))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if string(raw) != "server" && string(raw) != "client" {
		return "", errors.New("invalid LAN identity marker")
	}
	return string(raw), nil
}

// 每个目录只存一台机器的密钥，防止误把演示状态混入局域网。
func initializeLAN(dir, role string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(files) > 0 {
		return errors.New("LAN initialization needs a fresh private directory, choose another -dir")
	}
	marker, err := os.OpenFile(filepath.Join(dir, "lan-role"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = marker.WriteString(role)
	if err = errors.Join(err, marker.Sync(), marker.Close()); err != nil {
		return err
	}
	if err = lanpki.Generate(dir, role); err != nil {
		return err
	}
	if role == "server" {
		db, err := openStore(dir, role, false, nil)
		if err != nil {
			return err
		}
		if err = db.Close(); err != nil {
			return err
		}
	}
	return showIdentity(dir, role)
}

func showIdentity(dir, role string) error {
	if role == "" {
		return errors.New("no LAN identity here")
	}
	path, err := lanpki.ActivePath(dir, role)
	if err != nil {
		return err
	}
	fp, err := lanpki.Fingerprint(path)
	if err != nil {
		return err
	}
	fmt.Println("Public certificate:", path)
	fmt.Println("SHA-256:", fp)
	fmt.Println("Send only the .crt file. Confirm this fingerprint through another trusted channel.")
	return nil
}

func manageClients(o options, cmd string, args []string) error {
	if o.role != "server" {
		return errors.New("use a LAN server identity directory")
	}
	switch {
	case cmd == "clients" && len(args) == 0:
		_, clients, err := lanpki.ServerWithClients(o.dir)
		if err != nil {
			return err
		}
		slices.SortFunc(clients[1:], func(a, b lanpki.Grant) int {
			return strings.Compare(a.Fingerprint, b.Fingerprint)
		})
		fmt.Println("Configured clients:")
		for _, g := range clients {
			kind := "additional"
			if g.Primary {
				kind = "primary"
			}
			if g.Mode == "" {
				g.Mode = "revoked"
			}
			fmt.Println(kind, g.Mode, g.Fingerprint)
		}
		return nil
	case cmd == "pair-client" && len(args) == 3:
		if err := lanpki.PairClient(o.dir, args[0], args[1], args[2]); err != nil {
			return err
		}
		fmt.Println("Shared all resources with", args[2], "as", args[0])
	case cmd == "unpair-client" && len(args) == 1:
		if err := lanpki.UnpairClient(o.dir, args[0]); err != nil {
			return err
		}
		fmt.Println("Removed additional client", args[0])
	default:
		return errors.New(usage)
	}
	fmt.Println("Public listeners reload grants automatically. Restart other listeners to apply changes.")
	return nil
}
