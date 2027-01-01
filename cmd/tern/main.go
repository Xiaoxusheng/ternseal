// Command tern runs TernSeal, the TernSeal command-line client and server.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/Xiaoxusheng/ternseal"
	"github.com/Xiaoxusheng/ternseal/cluster"
	"github.com/Xiaoxusheng/ternseal/filetransfer"
	"github.com/Xiaoxusheng/ternseal/internal/lanpki"
	"github.com/Xiaoxusheng/ternseal/internal/localpki"
	"github.com/Xiaoxusheng/ternseal/store"
	"github.com/Xiaoxusheng/ternseal/wire"
)

const usage = `ternseal [options] command [args]
  demo                   run a temporary QUIC server and client (default)
  init                   initialize a loopback-only demo
  cluster-init APP1 PEER1 APP2 PEER2 APP3 PEER3
                         initialize three voters and one client in a new directory
  cluster-serve          serve an initialized cluster node (n1, n2 or n3)
  init-server            create the server identity and database
  init-client            create a client identity
  fingerprint            show this machine's public certificate and fingerprint
  pair PEER.crt SHA256   trust the other machine after checking its fingerprint
  pair-client ACCESS PEER.crt SHA256
                         add a shared client (read-only or read-write)
  unpair-client SHA256   remove an additional client
  clients                list configured client grants and revocations
  serve                  listen on the specified local UDP address
  mirror-init            offline: enable -mirror PATH on an existing server.db
  mirror-restore         offline: restore -mirror PATH to an absent server.db
  serve-files            serve a dedicated file namespace on this address
  files-maintain [gc | quota MiB]  inspect files or apply offline maintenance
  new-cert               stage a fresh local certificate and key
  activate-cert FP       activate a staged identity by fingerprint
  replace-peer OLD CERT FP
                         replace the paired peer after checking both fingerprints
  revoke-client FP       permanently refuse a client certificate
  gateway [options]      serve the browser gateway (see gateway -help)
  stream-adaptive NAME   encode stdin as a multi-rate broadcast with FFmpeg
  watch-adaptive NAME    play a multi-rate broadcast to stdout
  serve-live             serve messages and live byte streams on this address
  publish TOPIC TEXT     publish one message and print its cursor
  subscribe TOPIC [CURSOR]
                         follow retained and new messages after a cursor
  chat TOPIC             follow new messages and publish lines from stdin
  stream CHANNEL         send live bytes from stdin
  watch CHANNEL          write live bytes to stdout
  upload FILE            send a file to serve-files, resuming by content
  download ID DEST       resume and verify a file without overwriting DEST
  read PATH              read a resource
  put PATH DATA          store text, binary or JSON
  delete PATH            delete a resource
  call /jobs JSON        register a job
  invoke KEY /jobs JSON  register once per local step key (reuse identical JSON)
  resume TICKET          recover a pending job or write, may resend original bytes
  prepare /jobs JSON     save the CALL locally without sending
  send TICKET            send the pending original bytes
  check TICKET           fetch the original receipt
  result TICKET          read a previously saved local receipt offline
  seal TICKET            resolve or prevent a pending operation
  list                   show local ticket states
Options must precede the command.`

type options struct {
	downloadWindow                        int
	reuseFile                             string
	bindIP                                string
	allowCIDR                             string
	dir, addr, match, format, input, role string
	groupCommit, files, public, reconnect bool
	clusterClient, clusterWAN             bool
	checkpoint                            string
	maxDB, recoveryMiB                    int64
	maxReceipts, maxSeals                 uint64
	mirror                                string
}

func main() {
	var o options
	flag.StringVar(&o.dir, "dir", ".tern", "private state directory for one identity")
	// 单地址的默认值在目录类型确定后才应用，集群禁止任何显式地址覆盖。
	flag.Func("addr", "IP:port, or DNS:port for -public clients (default 127.0.0.1:7443)", nonemptyOption(&o.addr))
	flag.StringVar(&o.match, "match", "", "expected version in hex, or new for create-only PUT")
	flag.StringVar(&o.format, "format", "", "text, json, bytes (default text for PUT, json for CALL)")
	flag.StringVar(&o.input, "file", "", "read body from file instead of DATA")
	flag.BoolVar(&o.clusterWAN, "cluster-wan", false, "cluster-init: use longer timeouts for high-latency private networks")
	flag.BoolVar(&o.groupCommit, "group-commit", false, "serve: commit queued operations in one synchronous transaction")
	flag.StringVar(&o.bindIP, "bind-ip", "", "local UDP source IP for a public client")
	flag.Func("allow-cidr", "optional public QUIC client source prefix", nonemptyOption(&o.allowCIDR))
	flag.BoolVar(&o.public, "public", false, "opt in to Internet endpoints with a paired identity")
	flag.BoolVar(&o.reconnect, "reconnect", false, "reconnect subscribe, chat or watch after transport loss")
	flag.StringVar(&o.checkpoint, "checkpoint", "", "local name for durable -reconnect subscribe progress")
	flag.IntVar(&o.downloadWindow, "download-window", 0, "download: read up to 1..4 chunks at once (0 uses serial default)")
	flag.StringVar(&o.reuseFile, "reuse-file", "", "download: reuse verified matching blocks from this local file")
	registerStoreFlags(flag.CommandLine, &o)
	flag.Usage = func() { fmt.Fprintln(os.Stderr, usage); flag.PrintDefaults() }
	flag.Parse()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	err := run(ctx, o, flag.Args())
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func nonemptyOption(dst *string) func(string) error {
	return func(value string) error {
		if value == "" {
			return errors.New("expected a non-empty value")
		}
		*dst = value
		return nil
	}
}

func run(ctx context.Context, o options, args []string) error {
	if len(args) == 0 {
		args = []string{"demo"}
	}
	cmd, args := args[0], args[1:]
	if (o.downloadWindow != 0 || o.reuseFile != "") && cmd != "download" {
		return errors.New("-download-window and -reuse-file only support download")
	}
	if o.downloadWindow < 0 || o.downloadWindow > 4 {
		return errors.New("-download-window must be 0..4")
	}
	if o.clusterWAN && cmd != "cluster-init" {
		return errors.New("-cluster-wan only supports cluster-init")
	}
	if o.groupCommit && cmd != "serve" && cmd != "serve-files" {
		return errors.New("-group-commit only supports serve or serve-files")
	}
	if o.match != "" && cmd != "put" && cmd != "delete" {
		return errors.New("-match only supports put/delete")
	}
	if (o.input != "" || o.format != "") && cmd != "put" && cmd != "call" && cmd != "prepare" && cmd != "invoke" {
		return errors.New("unexpected body options")
	}
	if cmd == "cluster-init" || cmd == "cluster-serve" {
		return runCluster(ctx, o, cmd, args)
	}
	if _, err := os.Lstat(filepath.Join(o.dir, "cluster.json")); err == nil {
		if err := useClusterClient(&o, cmd); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	} else if o.addr == "" {
		o.addr = "127.0.0.1:7443"
	}
	role, err := readRole(o.dir)
	if err != nil {
		return err
	}
	if o.clusterClient {
		if role != "" {
			return errors.New("cannot mix cluster and paired identities")
		}
		role = "client"
	}
	o.role = role
	if !o.clusterClient {
		if err = validateOptions(o, cmd, args); err != nil {
			return err
		}
	}
	if err = validateStoreOptions(o, cmd, args); err != nil {
		return err
	}
	ctx = clientContext(ctx, o)
	switch cmd {
	case "new-cert", "activate-cert", "replace-peer", "revoke-client":
		return manageIdentity(o, cmd, args)
	case "mirror-init", "mirror-restore":
		return maintainMirror(o, cmd)
	case "files-maintain":
		return maintainFiles(o, args)
	case "gateway":
		return runGateway(ctx, o, args)
	case "stream-adaptive", "watch-adaptive":
		return runAdaptive(ctx, o, cmd, args)
	case "serve-live", "publish", "subscribe", "chat", "stream", "watch":
		return runLive(ctx, o, cmd, args)
	case "pair-client", "unpair-client", "clients":
		return manageClients(o, cmd, args)
	}
	if cmd == "pair" && len(args) == 2 {
		if role == "" {
			return errors.New("run init-server or init-client in a fresh directory first")
		}
		if err := lanpki.Pair(o.dir, role, args[0], args[1]); err != nil {
			return err
		}
		fmt.Println("Paired", role, "with verified peer certificate")
		return nil
	}
	if len(args) == 0 {
		switch cmd {
		case "demo":
			return demo(ctx)
		case "init":
			return initialize(o.dir)
		case "init-server", "init-client":
			return initializeLAN(o.dir, cmd[len("init-"):])
		case "fingerprint":
			return showIdentity(o.dir, role)
		case "serve", "serve-files":
			o.files = cmd == "serve-files"
			if role == "client" {
				return errors.New("client identity cannot serve")
			}
			return serve(ctx, o)
		case "list":
			if role == "server" {
				return errors.New("use the client state directory")
			}
			j, err := openJournal(o.dir)
			if err != nil {
				return err
			}
			defer j.Close()
			items, err := j.List()
			if err != nil {
				return err
			}
			for _, it := range items {
				fmt.Println(it.Ticket, it.Method, it.State)
			}
			return nil
		}
	}
	if len(args) < 1 {
		return errors.New(usage)
	}
	if role == "server" {
		return errors.New("use the client state directory")
	}
	if cmd == "upload" || cmd == "download" {
		return transferFile(ctx, o, cmd, args)
	}
	target := args[0]
	var req wire.Message
	switch cmd {
	case "put", "delete", "call", "prepare", "invoke":
		method := cmd
		if cmd == "invoke" {
			if target == "" || len(args) < 2 || args[1] != "/jobs" || (o.format != "" && o.format != "json") {
				return errors.New("expected invoke KEY /jobs with a JSON object")
			}
			method, args = "call", args[1:]
		}
		req, err = makeRequest(method, args, o)
		if err != nil {
			return err
		}
		if cmd == "invoke" && !bytes.HasPrefix(bytes.TrimSpace(req.Body), []byte("{")) {
			return errors.New("invoke requires a JSON object")
		}
	case "resume":
		if len(args) != 1 || len(target) != 20 {
			return errors.New("expected resume TICKET with a 20-character hex ticket")
		}
		if _, err := hex.DecodeString(target); err != nil {
			return errors.New("invalid ticket")
		}
	case "send", "check", "seal", "read", "result":
		if len(args) != 1 {
			return errors.New(usage)
		}
	default:
		return errors.New(usage)
	}

	if cmd == "result" || cmd == "seal" {
		j, err := openJournal(o.dir)
		if err != nil {
			return err
		}
		if cmd == "result" {
			defer j.Close()
			m, ok, e := j.Result(target)
			if e != nil {
				return e
			}
			if !ok {
				return errors.New("no final local receipt, use check")
			}
			return output(target, m, nil)
		}
		// 即使服务端离线或握手失败，放弃重发的决定仍须保存。
		if err = errors.Join(j.Stop(target), j.Close()); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	c, err := dial(ctx, o)
	if err != nil {
		return err
	}
	defer c.Close()
	if cmd == "read" {
		res, err := c.Read(ctx, target)
		return output("", res, err)
	}
	j, err := openJournal(o.dir)
	if err != nil {
		return err
	}
	defer j.Close()
	var res wire.Message
	id := target
	switch cmd {
	case "invoke":
		id, res, err = j.Invoke(ctx, c, target, req)
	case "resume":
		res, err = j.Resume(ctx, c, id)
	case "check":
		res, err = j.Check(ctx, c, id)
	case "seal":
		res, err = j.Seal(ctx, c, id)
	case "send":
		res, err = j.Send(ctx, c, id)
	default:
		id, err = j.Prepare(c, req)
		if err != nil {
			return err
		}
		if cmd == "prepare" {
			return json.NewEncoder(os.Stdout).Encode(map[string]string{"ticket": id, "state": "PENDING"})
		}
		res, err = j.Send(ctx, c, id)
	}
	return output(id, res, err)
}

func output(id string, res wire.Message, err error) error {
	if err != nil {
		if id != "" {
			return fmt.Errorf("ticket %s: %w", id, err)
		}
		return err
	}
	out := map[string]any{"code": res.Code.String()}
	if id != "" {
		out["ticket"] = id
	}
	if b := res.Fields[wire.Version]; len(b) > 0 {
		out["version"] = hex.EncodeToString(b)
	}
	if f := res.Fields[wire.Format]; len(f) > 0 {
		switch f[0] {
		case 1:
			out["base64"] = base64.StdEncoding.EncodeToString(res.Body)
		case 2:
			out["text"] = string(res.Body)
		case 3:
			out["json"] = json.RawMessage(res.Body)
		}
	}
	if err = json.NewEncoder(os.Stdout).Encode(out); err != nil {
		return err
	}
	if res.Code.IsAttemptError() {
		return fmt.Errorf("server returned %s", res.Code)
	}
	return nil
}

func makeRequest(cmd string, args []string, o options) (wire.Message, error) {
	method := map[string]wire.Code{"put": wire.Put, "delete": wire.Delete, "call": wire.Call, "prepare": wire.Call}[cmd]
	var body, match []byte
	var err error
	if o.match == "new" {
		match = make([]byte, 16)
	} else if o.match != "" {
		match, err = hex.DecodeString(o.match)
		if err != nil || len(match) != 16 {
			return wire.Message{}, errors.New("expected 16-byte hex version")
		}
	}
	if method == wire.Delete {
		if len(args) != 1 {
			return wire.Message{}, errors.New(usage)
		}
		return tern.NewWrite(method, args[0], 0, nil, match)
	}
	if o.input != "" {
		if len(args) != 1 {
			return wire.Message{}, errors.New("do not combine -file and inline data")
		}
		f, err := os.Open(o.input)
		if err != nil {
			return wire.Message{}, err
		}
		defer f.Close()
		body, err = io.ReadAll(io.LimitReader(f, wire.MaxBody+1))
		if err != nil {
			return wire.Message{}, err
		}
	} else {
		if len(args) != 2 {
			return wire.Message{}, errors.New(usage)
		}
		body = []byte(args[1])
	}
	if o.format == "" {
		o.format = "text"
		if method == wire.Call {
			o.format = "json"
		}
	}
	format := map[string]byte{"bytes": 1, "text": 2, "json": 3}[o.format]
	if format == 0 {
		return wire.Message{}, errors.New("unknown body format")
	}
	return tern.NewWrite(method, args[0], format, body, match)
}

func openJournal(dir string) (*tern.Journal, error) {
	return tern.OpenJournal(filepath.Join(dir, "client.db"))
}

func clientTLS(o options) (*tls.Config, error) {
	if o.role == "client" {
		return lanpki.Client(o.dir)
	}
	return localpki.Client(o.dir)
}

func dial(ctx context.Context, o options) (*tern.Client, error) {
	if o.clusterClient {
		return cluster.Dial(ctx, o.dir, o.public)
	}
	cfg, err := clientTLS(o)
	if err != nil {
		return nil, err
	}
	return tern.Dial(ctx, o.addr, cfg)
}

type memberAccess interface {
	Principal(*x509.Certificate) string
	Access(string) string
}

func openStore(dir, role string, groupCommit bool, clients memberAccess) (*store.Store, error) {
	return openLimitedStore(options{dir: dir, role: role, groupCommit: groupCommit}, clients)
}

func storeService(dir, role string) (string, error) {
	if role != "server" {
		return "local-tern-demo", nil
	}
	fp, err := lanpki.Fingerprint(filepath.Join(dir, "server.crt"))
	if err != nil {
		return "", err
	}
	return "ternseal-lan-" + fp, nil
}

func openLimitedStore(o options, clients memberAccess) (*store.Store, error) {
	service, err := storeService(o.dir, o.role)
	if err != nil {
		return nil, err
	}
	return store.Open(filepath.Join(o.dir, "server.db"), store.Options{
		Service:                 service,
		MaxDBBytes:              o.maxBytes(),
		GroupCommit:             o.groupCommit,
		MaxReceiptsPerPrincipal: o.maxReceipts,
		MaxSealsPerPrincipal:    o.maxSeals,
		RecoveryReserveBytes:    o.recoveryMiB << 20,
		MirrorPath:              o.mirror,
		Authorize: func(id store.Identity, req wire.Message) bool {
			if o.role != "server" {
				return (id.Tenant == "demo" || id.Tenant == "files-demo") && id.Principal == localpki.ClientName
			}
			access := clients.Access(id.Principal)
			return (id.Tenant == "paired" || id.Tenant == "files-paired") && (access == lanpki.ReadWrite || access == lanpki.ReadOnly && req.Code == wire.Read)
		},
	})
}

func initialize(dir string) error {
	for _, name := range []string{"server.db", "client.db", "live.db", "lan-role", "cluster.json", "app-ca.crt", "raft.db",
		filepath.Join("n1", "cluster.json"), filepath.Join("n2", "cluster.json"), filepath.Join("n3", "cluster.json"), filepath.Join("client", "cluster.json")} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("cannot initialize over %s", name)
		}
	}
	if err := localpki.Generate(dir); err != nil {
		return err
	}
	db, err := openStore(dir, "", false, nil)
	if err != nil {
		return err
	}
	return db.Close()
}

func serverTLS(o options) (*tls.Config, string, memberAccess, error) {
	if o.public {
		if o.role != "server" {
			return nil, "", nil, errors.New("public server identity required")
		}
		reg := lanpki.NewRegistry(o.dir)
		cfg, err := reg.TLS()
		return cfg, lanpki.Host, reg, err
	}
	if o.role == "server" {
		cfg, clients, err := lanpki.ServerWithClients(o.dir)
		return cfg, lanpki.Host, clients, err
	}
	cfg, err := localpki.Server(o.dir)
	return cfg, localpki.Host, nil, err
}

func listen(o options) (*tern.Server, *store.Store, error) {
	cfg, host, clients, err := serverTLS(o)
	if err != nil {
		return nil, nil, err
	}
	if _, err = os.Stat(filepath.Join(o.dir, "server.db")); err != nil {
		return nil, nil, err
	}
	db, err := openLimitedStore(o, clients)
	if err != nil {
		return nil, nil, err
	}
	// 文件服务复用原证书和存储，但与普通服务隔离资源及回执。
	tenant := "demo"
	if o.role == "server" {
		tenant = "paired"
	}
	if o.files {
		tenant = "files-" + tenant
	}
	handler := func(ctx context.Context, peer *x509.Certificate, req wire.Message) wire.Message {
		principal := localpki.ClientName
		if o.role == "server" {
			principal = clients.Principal(peer)
		} else if len(peer.DNSNames) != 1 || peer.DNSNames[0] != principal || time.Now().After(peer.NotAfter) {
			return wire.Message{Code: wire.Denied}
		}
		if ctx.Err() != nil {
			return wire.Message{Code: wire.Unavailable}
		}
		id := store.Identity{Tenant: tenant, Principal: principal}
		if o.files {
			return filetransfer.Handle(req, func(m wire.Message) wire.Message { return db.Handle(id, m) })
		}
		return db.Handle(id, req)
	}
	var s *tern.Server
	if reg, ok := clients.(*lanpki.Registry); ok {
		s, err = tern.ListenPublic(o.addr, host, cfg, handler, o.policy(reg))
	} else {
		s, err = tern.Listen(o.addr, host, cfg, handler)
	}
	if err != nil {
		db.Close()
		return nil, nil, err
	}
	return s, db, nil
}

func serve(ctx context.Context, o options) error {
	s, db, err := listen(o)
	if err != nil {
		return err
	}
	fmt.Println(tern.ALPN, "listening on", s.Addr())
	return errors.Join(s.Serve(ctx), db.Close())
}
