package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/Xiaoxusheng/ternseal/cluster"
)

func useClusterClient(o *options, cmd string) error {
	switch cmd {
	case "read", "put", "delete", "call", "invoke", "resume", "prepare", "send", "check", "seal", "list", "result":
	default:
		return errors.New("cluster directories only support cluster-serve or ordinary client requests")
	}
	if o.addr != "" {
		return errors.New("cluster client addresses are fixed by cluster-init, omit -addr")
	}
	if o.allowCIDR != "" || o.maxDB != 0 || o.reconnect || o.checkpoint != "" {
		return errors.New("cluster clients do not support listener, database or subscription options")
	}
	if o.bindIP != "" {
		ip, err := netip.ParseAddr(o.bindIP)
		if err != nil || !o.public || cmd == "list" || cmd == "result" || ip.Zone() != "" || ip.Is4In6() || (!ip.IsLoopback() && !ip.IsGlobalUnicast()) {
			return errors.New("-bind-ip requires a local unicast IP on a public network request")
		}
	}
	if err := cluster.ValidateClient(o.dir, o.public); err != nil {
		return err
	}
	o.clusterClient = true
	return nil
}

func clusterPrefix(o options) (netip.Prefix, error) {
	if o.allowCIDR == "" {
		return netip.Prefix{}, nil
	}
	p, err := netip.ParsePrefix(o.allowCIDR)
	if err != nil || !o.public || p.Addr().Is4In6() || p != p.Masked() {
		return netip.Prefix{}, errors.New("-allow-cidr requires a canonical IP prefix on a public cluster listener")
	}
	return p, nil
}

func runCluster(ctx context.Context, o options, cmd string, args []string) error {
	if o.addr != "" || o.bindIP != "" || o.mirror != "" || o.maxDB != 0 || o.maxReceipts != 0 || o.maxSeals != 0 || o.recoveryMiB != 0 || o.reconnect || o.checkpoint != "" {
		return errors.New("cluster commands take -dir, optional -public and server-only -allow-cidr")
	}
	if cmd == "cluster-init" {
		if len(args) != 6 || o.allowCIDR != "" {
			return errors.New("expected cluster-init APP1 PEER1 APP2 PEER2 APP3 PEER3")
		}
		var members [3]cluster.Member
		for i := range members {
			members[i] = cluster.Member{App: args[2*i], Peer: args[2*i+1]}
		}
		if err := cluster.InitWithOptions(o.dir, members, cluster.InitOptions{Public: o.public, WideArea: o.clusterWAN}); err != nil {
			return err
		}
		fmt.Println("Initialized n1, n2, n3 and client. Keep each private directory separate.")
		return nil
	}
	if cmd != "cluster-serve" || len(args) != 0 {
		return errors.New("cluster-serve expects a single node directory via -dir")
	}
	allow, err := clusterPrefix(o)
	if err != nil {
		return err
	}
	role, err := readRole(o.dir)
	if err != nil {
		return err
	}
	if role != "" {
		return errors.New("cannot mix cluster and paired identities")
	}
	n, err := cluster.Start(o.dir, cluster.Options{Public: o.public, AllowFrom: allow})
	if err != nil {
		return err
	}
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	fmt.Println("STARTED", n.ID())
	leader := false
	for {
		select {
		case <-ctx.Done():
			return n.Close()
		case <-n.Done():
			return n.Close()
		case <-ticker.C:
			if current := n.IsLeader(); current != leader {
				leader = current
				if leader {
					fmt.Println("LEADER", n.ID())
				} else {
					fmt.Println("FOLLOWER", n.ID())
				}
			}
		}
	}
}
