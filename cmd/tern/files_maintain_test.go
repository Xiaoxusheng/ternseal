package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Xiaoxusheng/ternseal/filetransfer"
	"github.com/Xiaoxusheng/ternseal/store"
	"github.com/Xiaoxusheng/ternseal/wire"
)

func TestFilesMaintainCLI(t *testing.T) {
	server := newLANServer(t)
	client := newLANClient(t, server)
	pc, pf := lanCert(t, client)
	lanCommand(t, server, "pair", pc, pf)
	server.files = true
	for _, args := range [][]string{{"quota"}, {"quota", "-1"}, {"quota", "1048577"}, {"quota", "1.5"}, {"gc", "extra"}, {"delete"}} {
		if err := run(t.Context(), server, append([]string{"files-maintain"}, args...)); err == nil {
			t.Fatal("invalid arguments accepted", args)
		}
	}
	if err := run(t.Context(), client, []string{"files-maintain"}); err == nil {
		t.Fatal("client accepted")
	}
	lanCommand(t, server, "files-maintain")
	lanCommand(t, server, "files-maintain", "quota", "1")
	path := filepath.Join(t.TempDir(), "data.bin")
	if err := os.WriteFile(path, bytes.Repeat([]byte{0x35}, filetransfer.ChunkSize), 0600); err != nil {
		t.Fatal(err)
	}
	// 配额恰好够第一块，发布清单需要更多空间。不得丢弃已成功写入的块。
	if !t.Run("quota full", func(t *testing.T) {
		c := connectLAN(t, client, startLAN(t, server))
		if _, err := filetransfer.Upload(t.Context(), c, path, nil); err == nil || !strings.Contains(err.Error(), wire.Busy.String()) {
			t.Fatal("expected BUSY", err)
		}
	}) {
		return
	}
	service, err := storeService(server.dir, server.role)
	if err != nil {
		t.Fatal(err)
	}
	inspect := func() store.FileReport {
		t.Helper()
		report, err := store.MaintainFiles(filepath.Join(server.dir, "server.db"), service, "files-paired", store.FileMaintenance{})
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	if r := inspect(); r.QuotaBytes != 1<<20 || r.UsedBytes != 1<<20 || r.Manifests != 0 || r.Orphans != 1 {
		t.Fatal(r)
	}
	lanCommand(t, server, "files-maintain", "gc")
	lanCommand(t, server, "files-maintain", "quota", "2")
	if !t.Run("resume", func(t *testing.T) {
		c := connectLAN(t, client, startLAN(t, server))
		up, err := filetransfer.Upload(t.Context(), c, path, nil)
		if err != nil || up.Reused != 1 {
			t.Fatal("failed to reuse orphan after increasing quota", up, err)
		}
	}) {
		return
	}
	lanCommand(t, server, "files-maintain", "gc")
	lanCommand(t, server, "files-maintain", "quota", "0")
	if r := inspect(); r.QuotaBytes != 0 || r.UsedBytes <= 1<<20 || r.Manifests != 1 || r.Orphans != 0 {
		t.Fatal(r)
	}
}
