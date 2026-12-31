package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal"
	"github.com/Xiaoxusheng/ternseal/filetransfer"
	"github.com/Xiaoxusheng/ternseal/wire"
)

func TestLANFileSharing(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	server := newLANServer(t)
	primary, reader := newLANClient(t, server), newLANClient(t, server)
	pc, pf := lanCert(t, primary)
	rc, rf := lanCert(t, reader)
	lanCommand(t, server, "pair", pc, pf)
	lanCommand(t, server, "pair-client", "read-only", rc, rf)

	var manifest string
	server.files = true
	if !t.Run("file service", func(t *testing.T) {
		addr := startLAN(t, server)
		p := connectLAN(t, primary, addr)
		reader.addr = addr
		data := bytes.Repeat([]byte{0, 1, 2, 255}, filetransfer.ChunkSize/4+1)
		source := filepath.Join(t.TempDir(), "source.bin")
		if err := os.WriteFile(source, data, 0600); err != nil {
			t.Fatal(err)
		}
		result, err := filetransfer.Upload(ctx, p, source, nil)
		if err != nil || result.Chunks != 2 || len(result.ID) != 64 {
			t.Fatal("primary upload", result.Chunks, err)
		}
		manifest = "/tern-files/v1/manifest/" + result.ID[:32] + "/" + result.ID[32:]
		if res, err := p.Read(ctx, manifest); err != nil || res.Code != wire.Value {
			t.Fatal("missing uploaded manifest", res.Code, err)
		}
		dest := filepath.Join(t.TempDir(), "received.bin")
		lanCommand(t, reader, "download", result.ID, dest)
		got, err := os.ReadFile(dest)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatal("download mismatch", err)
		}
		reader.downloadWindow = 3
		reader.reuseFile = dest
		updated := filepath.Join(t.TempDir(), "copy.bin")
		lanCommand(t, reader, "download", result.ID, updated)
		if got, err := os.ReadFile(updated); err != nil || !bytes.Equal(got, data) {
			t.Fatal("reused file mismatch", err)
		}
		reader.downloadWindow = 0
		reader.reuseFile = ""
		// 全新内容必然要求 PUT，避免命中可通过 READ 验证的已有内容。
		fresh := filepath.Join(t.TempDir(), "fresh.bin")
		if err := os.WriteFile(fresh, []byte("new content"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := run(ctx, reader, []string{"upload", fresh}); err == nil || !strings.Contains(err.Error(), wire.Denied.String()) {
			t.Fatalf("read-only upload: want DENIED, got %v", err)
		}
		if got, err := filetransfer.Upload(ctx, p, fresh, nil); err != nil || got.Reused != 0 {
			t.Fatal("denied upload left a chunk behind", got.Reused, err)
		}
		put, err := tern.NewWrite(wire.Put, "/ordinary", 2, []byte("hello"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if res, err := p.RoundTrip(ctx, put); err != nil || res.Code != wire.Denied {
			t.Fatal("ordinary PUT on file service", res.Code, err)
		}
	}) {
		return
	}

	// 用同一个数据库和同一张主证书重启为普通服务，验证命名空间隔离。
	server.files = false
	p := connectLAN(t, primary, startLAN(t, server))
	if res, err := p.Read(ctx, manifest); err != nil || res.Code != wire.Missing {
		t.Fatal("file manifest visible to ordinary service", res.Code, err)
	}
}

func TestDownloadOptions(t *testing.T) {
	for _, tc := range []struct {
		o   options
		cmd string
	}{
		{options{downloadWindow: -1}, "download"},
		{options{downloadWindow: 5}, "download"},
		{options{downloadWindow: 2}, "upload"},
		{options{reuseFile: "old.bin"}, "read"},
	} {
		if err := run(t.Context(), tc.o, []string{tc.cmd}); err == nil || !strings.Contains(err.Error(), "-download-window") {
			t.Fatal("unexpected option validation", tc, err)
		}
	}
}
