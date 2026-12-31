package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/live"
)

func gatewayTestToken(t *testing.T, path string) string {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	token := hex.EncodeToString(b[:])
	if err := os.WriteFile(path, []byte(token+"\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return token
}

func gatewayForTest(t *testing.T, o options) (*gateway, string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "access")
	token := gatewayTestToken(t, path)
	g := &gateway{options: o, peers: make(map[netip.Addr]*gatewayPeer)}
	if !g.reload(t.Context(), path) {
		t.Fatal("load token")
	}
	return g, path, token
}

func TestGatewayBinding(t *testing.T) {
	normal := options{role: "client"}
	public := options{role: "client", public: true}
	g := gatewayOptions{listen: "127.0.0.1:0", token: "access"}
	if err := g.validate(normal); err != nil {
		t.Fatal(err)
	}
	g.listen = "192.168.1.20:443"
	if g.validate(public) == nil {
		t.Fatal("no HTTPS")
	}
	g.cert, g.key = "cert", "key"
	if g.validate(options{public: true}) == nil || g.validate(normal) == nil {
		t.Fatal("unpaired or implicit external listener")
	}
	if err := g.validate(public); err != nil {
		t.Fatal(err)
	}
	g.listen = "0.0.0.0:443"
	if g.validate(public) == nil {
		t.Fatal("wildcard")
	}
	if err := runGateway(t.Context(), normal, []string{"-listen", "127.0.0.1:0"}); err == nil {
		t.Fatal("missing token")
	}
}

func TestGatewayGuards(t *testing.T) {
	g, path, token := gatewayForTest(t, options{})
	for _, test := range []struct {
		method, path, origin, site, auth, body, mime string
		status                                       int
	}{
		{"GET", "/", "", "", "", "", "", 200},
		{"GET", "/api/events/room", "", "", "", "", "", 401},
		{"GET", "/api/events/room", "", "", token + "extra", "", "", 401},
		{"GET", "/api/events/room?ignored=value", "", "", token, "", "", 400},
		{"GET", "/api/events/room", "https://other.invalid", "", token, "", "", 403},
		{"GET", "/api/events/room", "", "cross-site", token, "", "", 403},
		{"POST", "/api/publish/room", "http://other.invalid", "", token, "abc", "text/plain", 403},
		{"GET", "/api/publish/room", "", "", token, "", "", 405},
		{"GET", "/api/events/..", "", "", token, "", "", 400},
		{"GET", "/api/events/a/b", "", "", token, "", "", 400},
		{"GET", "/api/events/%2e%2e", "", "", token, "", "", 400},
		{"POST", "/api/publish/room", "", "", token, "{}", "application/json", 415},
		{"POST", "/api/publish/room", "", "", token, "", "text/plain", 400},
		{"POST", "/api/publish/room", "", "", token, "\xff", "text/plain", 400},
		{"POST", "/api/publish/room", "", "", token, strings.Repeat("x", live.MaxMessage+1), "text/plain", 413},
	} {
		r := httptest.NewRequest(test.method, "http://localhost"+test.path, strings.NewReader(test.body))
		if test.auth != "" {
			r.Header.Set("Authorization", "Bearer "+test.auth)
		}
		if test.origin != "" {
			r.Header.Set("Origin", test.origin)
		}
		if test.site != "" {
			r.Header.Set("Sec-Fetch-Site", test.site)
		}
		if test.mime != "" {
			r.Header.Set("Content-Type", test.mime)
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != test.status {
			t.Errorf("%s %s got %d want %d", test.method, test.path, w.Code, test.status)
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Security-Policy") == "" || strings.Contains(w.Body.String(), token) {
			t.Fatal("privacy")
		}
	}
	r := httptest.NewRequest("GET", "http://other.invalid/", nil)
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("loopback Host check")
	}
	if err := os.WriteFile(path, []byte("short"), 0600); err != nil {
		t.Fatal(err)
	}
	if g.reload(t.Context(), path) {
		t.Fatal("invalid token accepted")
	}
}

func TestGatewayQuota(t *testing.T) {
	g, _, token := gatewayForTest(t, options{})
	r := httptest.NewRequest("GET", "http://localhost/", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	var release []func()
	for range 6 {
		_, closeReq, status := g.admit(r)
		if status != 0 {
			t.Fatal(status)
		}
		release = append(release, closeReq)
	}
	if _, _, status := g.admit(r); status != 429 {
		t.Fatal("too many active requests")
	}
	for _, f := range release {
		f()
	}
	r.Header.Del("Authorization")
	for i := 7; i < 120; i++ {
		if _, _, status := g.admit(r); status != 401 {
			t.Fatal(status)
		}
	}
	if _, _, status := g.admit(r); status != 429 {
		t.Fatal("rate")
	}
	for _, p := range g.peers {
		p.start = time.Now().Add(-time.Minute)
	}
	if _, _, status := g.admit(r); status != 401 {
		t.Fatal("recovery")
	}
}

func TestGatewayRoundTrip(t *testing.T) {
	o := options{addr: "127.0.0.1:0", dir: t.TempDir()}
	lanCommand(t, o, "init")
	o.addr = startLiveCLI(t, o)
	g, path, token := gatewayForTest(t, o)
	server := httptest.NewTLSServer(g)
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	request := func(method, path, body, last string, want int) io.ReadCloser {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, server.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Origin", server.URL)
		r.Header.Set("Authorization", "Bearer "+token)
		if method == "POST" {
			r.Header.Set("Content-Type", "text/plain; charset=UTF-8")
		}
		if last != "" {
			r.Header.Set("Last-Event-ID", last)
		}
		res, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != want {
			res.Body.Close()
			t.Fatalf("%s got %d want %d", path, res.StatusCode, want)
		}
		return res.Body
	}
	publish := func(msg string) string {
		t.Helper()
		body := request("POST", "/api/publish/room", msg, "", 200)
		defer body.Close()
		var result map[string]string
		if err := json.NewDecoder(body).Decode(&result); err != nil {
			t.Fatal(err)
		}
		return result["cursor"]
	}
	receive := func(stream io.Reader, msg, id string) {
		t.Helper()
		scan := bufio.NewScanner(stream)
		var seen string
		for scan.Scan() {
			if s, ok := strings.CutPrefix(scan.Text(), "id: "); ok {
				seen = s
			}
			if raw, ok := strings.CutPrefix(scan.Text(), "data: "); ok {
				var event map[string]string
				if err := json.Unmarshal([]byte(raw), &event); err != nil {
					t.Fatal(err)
				}
				if event["text"] != msg || event["cursor"] != id || seen != id {
					t.Fatal("unexpected event")
				}
				return
			}
		}
		t.Fatal("missing event", scan.Err())
	}
	first := request("GET", "/api/events/room", "", "", 200)
	msg := "测试\n\nevent: fake\n<script>"
	anchor := publish(msg)
	receive(first, msg, anchor)
	first.Close()
	next := publish("resume")
	request("GET", "/api/events/other", "", anchor, 409).Close()
	request("GET", "/api/events/room", "", "bad", 400).Close()
	second := request("GET", "/api/events/room", "", anchor, 200)
	defer second.Close()
	receive(second, "resume", next)
	watch := request("GET", "/api/watch/camera", "", "", 200)
	defer watch.Close()
	client := connectLiveCLI(t, ctx, o)
	src, err := client.OpenStream(ctx, "camera")
	if err != nil {
		t.Fatal(err)
	}
	expected := bytes.Repeat([]byte{0, 255, 0, 2}, live.MaxMedia)
	if _, err = src.Write(expected); err != nil {
		t.Fatal(err)
	}
	if err = src.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(watch)
	if err != nil || !bytes.Equal(got, expected) {
		t.Fatal("live bytes", len(got), err)
	}
	newer := gatewayTestToken(t, path)
	if !g.reload(ctx, path) {
		t.Fatal("reload")
	}
	if _, err := io.ReadAll(second); err != nil {
		t.Fatal("subscription close", err)
	}
	request("GET", "/api/events/room", "", "", 401).Close()
	token = newer
	publish("rotated")
}
