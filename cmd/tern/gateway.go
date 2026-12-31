package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed web/index.html web/app.js web/style.css
var gatewayUI embed.FS

type gatewayOptions struct {
	listen, token, cert, key string
}

func (g gatewayOptions) validate(o options) error {
	ep, err := netip.ParseAddrPort(g.listen)
	if err != nil || ep.Addr().Zone() != "" || ep.Addr().Is4In6() || !(ep.Addr().IsLoopback() || ep.Addr().IsGlobalUnicast()) {
		return errors.New("gateway requires a numeric listen IP:port")
	}
	if o.role == "server" {
		return errors.New("gateway requires a client identity")
	}
	if g.token == "" || (g.cert == "") != (g.key == "") {
		return errors.New("gateway requires -token-file and either both or neither TLS files")
	}
	if !ep.Addr().IsLoopback() && (!o.public || g.cert == "" || o.role != "client") {
		return errors.New("non-loopback gateway requires -public, a paired client and HTTPS")
	}
	return nil
}

func runGateway(ctx context.Context, o options, args []string) error {
	var cfg gatewayOptions
	fs := flag.NewFlagSet("gateway", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&cfg.listen, "listen", "127.0.0.1:8080", "HTTP(S) IP:port")
	fs.StringVar(&cfg.token, "token-file", "", "private bearer token file")
	fs.StringVar(&cfg.cert, "tls-cert", "", "HTTPS certificate chain")
	fs.StringVar(&cfg.key, "tls-key", "", "HTTPS private key")
	err := fs.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		fs.SetOutput(os.Stdout)
		fs.PrintDefaults()
		return nil
	}
	if err != nil || fs.NArg() != 0 {
		return errors.New("gateway -token-file FILE [-listen IP:port] [-tls-cert CERT -tls-key KEY]")
	}
	if err := cfg.validate(o); err != nil {
		return err
	}
	if _, err := clientTLS(o); err != nil {
		return err
	}
	g := &gateway{options: o, peers: make(map[netip.Addr]*gatewayPeer)}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if !g.reload(ctx, cfg.token) {
		return errors.New("gateway requires a regular token file with 32 to 256 printable ASCII characters, no spaces")
	}
	var cert tls.Certificate
	if cfg.cert != "" {
		var err error
		cert, err = tls.LoadX509KeyPair(cfg.cert, cfg.key)
		if err != nil {
			return errors.New("gateway cannot load HTTPS certificate and key")
		}
	}
	ln, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	var active atomic.Int32
	srv := &http.Server{
		Handler: g, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 20 * time.Second, IdleTimeout: 45 * time.Second, MaxHeaderBytes: 12 << 10,
		BaseContext: func(net.Listener) context.Context { return ctx },
		ConnState: func(c net.Conn, state http.ConnState) {
			switch state {
			case http.StateNew:
				if active.Add(1) > 64 {
					c.Close()
				}
			case http.StateClosed, http.StateHijacked:
				active.Add(-1)
			}
		},
	}
	scheme := "http"
	if cfg.cert != "" {
		scheme = "https"
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				srv.Close()
				return
			case <-tick.C:
				g.reload(ctx, cfg.token)
			}
		}
	}()
	fmt.Printf("gateway listening on %s://%s\n", scheme, ln.Addr())
	if cfg.cert != "" {
		err = srv.ServeTLS(ln, "", "")
	} else {
		err = srv.Serve(ln)
	}
	cancel()
	<-done
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

type gatewayPeer struct {
	start            time.Time
	requests, active int
}

// 每次更换令牌都撤销原有的长连接。文件损坏或消失时停止授权。
type gateway struct {
	options    options
	mu         sync.Mutex
	epoch      context.Context
	invalidate context.CancelFunc
	digest     [32]byte
	available  bool
	peers      map[netip.Addr]*gatewayPeer
	active     int
}

func readGatewayToken(path string) ([32]byte, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 258 {
		return [32]byte{}, false
	}
	f, err := os.Open(path)
	if err != nil {
		return [32]byte{}, false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 259))
	if err != nil || len(raw) > 258 {
		return [32]byte{}, false
	}
	s := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	if len(s) < 32 || len(s) > 256 {
		return [32]byte{}, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 33 || s[i] > 126 {
			return [32]byte{}, false
		}
	}
	return sha256.Sum256([]byte(s)), true
}

func (g *gateway) reload(ctx context.Context, path string) bool {
	digest, ok := readGatewayToken(path)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.epoch == nil || g.available != ok || g.digest != digest {
		if g.invalidate != nil {
			g.invalidate()
		}
		g.epoch, g.invalidate = context.WithCancel(ctx)
		g.digest, g.available = digest, ok
	}
	return ok
}

// 限额按直连地址统计，忽略客户端可伪造的转发头。IPv6 按 /64 合并。
func (g *gateway) admit(r *http.Request) (context.Context, func(), int) {
	addr, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return nil, nil, http.StatusForbidden
	}
	ip := addr.Addr().Unmap()
	if ip.Is6() {
		ip = netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	peer := g.peers[ip]
	if peer == nil {
		if len(g.peers) >= 1024 {
			for k, p := range g.peers {
				if p.active == 0 && now.Sub(p.start) >= time.Minute {
					delete(g.peers, k)
				}
			}
			if len(g.peers) >= 1024 {
				return nil, nil, http.StatusTooManyRequests
			}
		}
		peer = &gatewayPeer{start: now}
		g.peers[ip] = peer
	}
	if now.Sub(peer.start) >= time.Minute {
		peer.start = now
		peer.requests = 0
	}
	if peer.requests >= 120 {
		return nil, nil, http.StatusTooManyRequests
	}
	peer.requests++
	token, present := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	digest := sha256.Sum256([]byte(token))
	if !g.available || !present || len(r.Header.Values("Authorization")) != 1 || subtle.ConstantTimeCompare(g.digest[:], digest[:]) != 1 {
		return nil, nil, http.StatusUnauthorized
	}
	if g.active >= 24 || peer.active >= 6 {
		return nil, nil, http.StatusTooManyRequests
	}
	peer.active++
	g.active++
	return g.epoch, func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		peer.active--
		g.active--
	}, 0
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; media-src blob:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
		host := r.Host
		if name, _, err := net.SplitHostPort(host); err == nil {
			host = name
		}
		ip, err := netip.ParseAddr(host)
		if host != "localhost" && (err != nil || !ip.IsLoopback()) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}
	if origin := r.Header.Get("Origin"); len(r.Header.Values("Origin")) > 1 || origin != "" && origin != scheme+"://"+r.Host {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.URL.RawQuery != "" || r.URL.RawPath != "" || r.URL.ForceQuery {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	switch r.URL.Path {
	case "/", "/style.css", "/app.js":
		if r.Method != "GET" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		name, mime := r.URL.Path, "text/html"
		switch name {
		case "/":
			name = "/index.html"
		case "/app.js":
			mime = "text/javascript"
		case "/style.css":
			mime = "text/css"
		}
		b, err := gatewayUI.ReadFile("web" + name)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		h.Set("Content-Type", mime+"; charset=utf-8")
		w.Write(b)
		return
	}
	epoch, release, status := g.admit(r)
	if status != 0 {
		if status == http.StatusUnauthorized {
			h.Set("WWW-Authenticate", "Bearer")
		}
		w.WriteHeader(status)
		return
	}
	defer release()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(epoch, cancel)
	defer stop()
	g.proxy(w, r.WithContext(ctx))
}
