package main

import (
	"bytes"
	"flag"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/Xiaoxusheng/ternseal"
	"github.com/Xiaoxusheng/ternseal/wire"
)

func TestStoreFlagsCLI(t *testing.T) {
	parse := func(args ...string) (options, error) {
		var o options
		fs := flag.NewFlagSet("tern", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		registerStoreFlags(fs, &o)
		err := fs.Parse(args)
		return o, err
	}
	for _, arg := range []string{"-max-receipts=-1", "-max-seals=18446744073709551616", "-recovery-mib=1.5", "-mirror= "} {
		if _, err := parse(arg); err == nil {
			t.Fatal("invalid flag accepted", arg)
		}
	}
	o, err := parse("-max-receipts", "5", "-max-seals", "2", "-max-db-mib", "8", "-recovery-mib", "1", "-mirror", "sync.db")
	if err != nil || o.maxReceipts != 5 || o.maxSeals != 2 || o.maxDB != 8 || o.recoveryMiB != 1 || o.mirror != "sync.db" {
		t.Fatal("incorrect store flags", o, err)
	}
	o.public = true
	if err = validateStoreOptions(o, "serve", nil); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []options{
		{maxReceipts: 1}, {maxSeals: 1}, {recoveryMiB: 1, public: true}, {mirror: "sync.db"},
	} {
		for _, cmd := range []string{"serve-live", "serve-files", "files-maintain", "put"} {
			if err := validateStoreOptions(bad, cmd, nil); err == nil {
				t.Fatal("accepted flags", cmd, bad)
			}
		}
	}
	for _, bad := range []options{
		{recoveryMiB: 1}, {public: true, recoveryMiB: -1}, {public: true, recoveryMiB: 1024},
		{public: true, maxDB: 7, recoveryMiB: 7}, {public: true, recoveryMiB: 1 << 50},
		{public: true, mirror: "sync.db", recoveryMiB: 16},
	} {
		if err := validateStoreOptions(bad, "serve", nil); err == nil {
			t.Fatal("invalid reserve accepted", bad)
		}
	}
}

func TestMirrorMaintenanceCLI(t *testing.T) {
	server := newLANServer(t)
	client := newLANClient(t, server)
	pc, pf := lanCert(t, client)
	lanCommand(t, server, "pair", pc, pf)
	mirror := filepath.Join(t.TempDir(), "mirror.db")
	client.mirror = mirror
	for _, cmd := range []string{"mirror-init", "mirror-restore"} {
		for _, o := range []options{server, client} {
			if err := run(t.Context(), o, []string{cmd}); err == nil {
				t.Fatal("missing mirror or client role accepted", cmd, o.role)
			}
		}
		extra := server
		extra.mirror = mirror
		if err := run(t.Context(), extra, []string{cmd, "extra"}); err == nil {
			t.Fatal("extra arguments accepted", cmd)
		}
	}
	server.mirror = mirror
	client.mirror = ""
	lanCommand(t, server, "mirror-init")
	plain := server
	plain.mirror = ""
	if db, err := openLimitedStore(plain, nil); err == nil {
		db.Close()
		t.Fatal("mirror-bound store opened without mirror")
	}
	if err := run(t.Context(), server, []string{"mirror-restore"}); err == nil {
		t.Fatal("restored over an existing database")
	}
	// 同时启用两种配额。恢复后必须保留原回执、封存和已用计数。
	listener := server
	listener.maxReceipts, listener.maxSeals = 1, 1
	listener.groupCommit = true
	write := func(target string) wire.Message {
		t.Helper()
		req, err := tern.NewWrite(wire.Put, target, 2, []byte("value"), nil)
		if err != nil {
			t.Fatal(err)
		}
		return req
	}
	a, b, c := write("/a"), write("/b"), write("/c")
	sealB, err := tern.Reference(b, wire.Seal)
	if err != nil {
		t.Fatal(err)
	}
	sealC, err := tern.Reference(c, wire.Seal)
	if err != nil {
		t.Fatal(err)
	}
	var version []byte
	if !t.Run("before", func(t *testing.T) {
		cli := connectLAN(t, client, startLAN(t, listener))
		version = expectStoreReply(t, cli, a, wire.Stored).Fields[wire.Version]
		expectStoreReply(t, cli, b, wire.Busy)
		expectStoreReply(t, cli, sealB, wire.Sealed)
		expectStoreReply(t, cli, sealC, wire.Busy)
	}) {
		return
	}
	path := filepath.Join(server.dir, "server.db")
	if err = os.Rename(path, path+".offline"); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), server, []string{"mirror-init"}); err == nil {
		t.Fatal("mirror initialization accepted an absent local database")
	}
	lanCommand(t, server, "mirror-restore")
	cli := connectLAN(t, client, startLAN(t, listener))
	if res := expectStoreReply(t, cli, a, wire.Stored); len(version) == 0 || !bytes.Equal(version, res.Fields[wire.Version]) {
		t.Fatal("restored operation lost its original receipt")
	}
	expectStoreReply(t, cli, b, wire.Sealed)
	expectStoreReply(t, cli, c, wire.Busy)
	expectStoreReply(t, cli, sealC, wire.Busy)
	if res, err := cli.Read(t.Context(), "/a"); err != nil || res.Code != wire.Value || string(res.Body) != "value" {
		t.Fatal("missing restored resource", res.Code, err)
	}
}

func TestRecoveryReserveCLI(t *testing.T) {
	server, client := publicPair(t)
	server.maxDB, server.recoveryMiB = 2, 1
	cli := connectLAN(t, client, startLAN(t, server))
	large, err := tern.NewWrite(wire.Put, "/large", 1, make([]byte, 1<<20), nil)
	if err != nil {
		t.Fatal(err)
	}
	next, err := tern.NewWrite(wire.Put, "/next", 2, []byte("next"), nil)
	if err != nil {
		t.Fatal(err)
	}
	seal, err := tern.Reference(next, wire.Seal)
	if err != nil {
		t.Fatal(err)
	}
	expectStoreReply(t, cli, large, wire.Stored)
	expectStoreReply(t, cli, next, wire.Busy)
	expectStoreReply(t, cli, seal, wire.Sealed)
	expectStoreReply(t, cli, large, wire.Stored)
}

func expectStoreReply(t *testing.T, cli *tern.Client, req wire.Message, want wire.Code) wire.Message {
	t.Helper()
	res, err := cli.RoundTrip(t.Context(), req)
	if err != nil || res.Code != want {
		t.Fatalf("%s: got %s, want %s (%v)", req.Code, res.Code, want, err)
	}
	return res
}
