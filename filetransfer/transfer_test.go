package filetransfer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Xiaoxusheng/ternseal"
	"github.com/Xiaoxusheng/ternseal/store"
	"github.com/Xiaoxusheng/ternseal/wire"
)

type testPeer struct {
	db                  *store.Store
	writes, published   int
	drop, corrupt, race bool
}

func newPeer(t *testing.T) *testPeer {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "data.db"), store.Options{Service: "file-test", Authorize: func(_ store.Identity, _ wire.Message) bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	return &testPeer{db: db}
}

func (p *testPeer) Read(ctx context.Context, path string) (wire.Message, error) {
	return p.RoundTrip(ctx, wire.Message{Code: wire.Read, Fields: map[byte][]byte{wire.Target: []byte(path)}})
}

func (p *testPeer) RoundTrip(ctx context.Context, req wire.Message) (wire.Message, error) {
	if err := ctx.Err(); err != nil {
		return wire.Message{}, err
	}
	path := string(req.Fields[wire.Target])
	next := func(m wire.Message) wire.Message {
		return p.db.Handle(store.Identity{Tenant: "test", Principal: "test"}, m)
	}
	if p.race && req.Code == wire.Put {
		p.race = false
		winner := req
		winner.Fields = map[byte][]byte{}
		for k, v := range req.Fields {
			winner.Fields[k] = bytes.Clone(v)
		}
		winner.Fields[wire.Op][23] ^= 1
		if Handle(winner, next).Code != wire.Stored {
			return wire.Message{}, errors.New("simulated writer failed")
		}
	}
	res := Handle(req, next)
	if res.Code == wire.Stored {
		p.writes++
		if strings.HasPrefix(path, index) {
			p.published++
		}
		if p.drop {
			p.drop = false
			return wire.Message{}, errors.New("simulated lost reply")
		}
	}
	if p.corrupt && req.Code == wire.Read && strings.HasPrefix(path, chunk) && len(res.Body) > 0 {
		res.Body[0] ^= 1
	}
	return res, nil
}

func testSource(t *testing.T, b []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestResumeAndVerify(t *testing.T) {
	p := newPeer(t)
	ctx := t.Context()
	data := append(bytes.Repeat([]byte{0x99}, ChunkSize), 42)
	src := testSource(t, data)
	p.drop = true
	if _, err := Upload(ctx, p, src, nil); err == nil || p.writes != 1 || p.published != 0 {
		t.Fatal("lost response published a manifest")
	}
	up, err := Upload(ctx, p, src, nil)
	if err != nil || up.Chunks != 2 || up.Reused != 1 || up.SHA256 != digest(data) || p.writes != 3 || p.published != 1 {
		t.Fatal(up, err)
	}
	again, err := Upload(ctx, p, src, nil)
	if err != nil || again.ID != up.ID || again.Reused != 2 || p.writes != 3 {
		t.Fatal(again, err)
	}
	cache, dst := t.TempDir(), filepath.Join(t.TempDir(), "download")
	interrupted, cancel := context.WithCancel(ctx)
	defer cancel()
	if _, err = Download(interrupted, p, up.ID, dst, cache, func(i, n int) {
		if i == 1 {
			cancel()
		}
	}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err = os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("early publication")
	}
	got, err := Download(ctx, p, up.ID, dst, cache, nil)
	if err != nil || got.Reused != 1 || got.SHA256 != up.SHA256 {
		t.Fatal(got, err)
	}
	if _, err = Download(ctx, p, up.ID, dst, cache, nil); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(dst); err != nil || !bytes.Equal(b, data) {
		t.Fatal("changed destination", err)
	}
}

func TestEmptyAndConcurrentCreate(t *testing.T) {
	p := newPeer(t)
	for _, data := range [][]byte{nil, []byte("abc")} {
		p.race = true
		up, err := Upload(t.Context(), p, testSource(t, data), nil)
		if err != nil || p.race {
			t.Fatal(err)
		}
		dst := filepath.Join(t.TempDir(), "out")
		if _, err = Download(t.Context(), p, up.ID, dst, t.TempDir(), nil); err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(dst); err != nil || !bytes.Equal(b, data) {
			t.Fatal(err)
		}
	}
}

func TestChangedSource(t *testing.T) {
	for _, change := range []string{"append", "replace"} {
		t.Run(change, func(t *testing.T) {
			p := newPeer(t)
			path := testSource(t, []byte("old"))
			_, err := Upload(t.Context(), p, path, func(i, n int) {
				if change == "replace" {
					// Windows 默认不允许重命名已打开的文件，用截断验证源文件变更。
					if runtime.GOOS == "windows" {
						if err := os.WriteFile(path, []byte("x"), 0600); err != nil {
							t.Fatal(err)
						}
						return
					}
					if err := os.Rename(path, path+".old"); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, []byte("new"), 0600); err != nil {
						t.Fatal(err)
					}
					return
				}
				f, e := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
				if e != nil {
					t.Fatal(e)
				}
				_, e = f.Write([]byte("more"))
				if e = errors.Join(e, f.Close()); e != nil {
					t.Fatal(e)
				}
			})
			if err == nil || !strings.Contains(err.Error(), "source changed") || p.published != 0 {
				t.Fatalf("changed source: err=%v published=%d", err, p.published)
			}
		})
	}
}

func TestInvalidDataNeverPublished(t *testing.T) {
	p := newPeer(t)
	data := []byte("abc")
	up, err := Upload(t.Context(), p, testSource(t, data), nil)
	if err != nil {
		t.Fatal(err)
	}
	dir, cache := t.TempDir(), t.TempDir()
	dst := filepath.Join(dir, "out")
	reject := func(id string) {
		t.Helper()
		if _, err := Download(t.Context(), p, id, dst, cache, nil); err == nil {
			t.Fatal("unexpected success")
		}
		if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
			t.Fatal("destination was not cleaned", err)
		}
	}
	reject("../bad")
	reject(digest(nil))
	p.corrupt = true
	reject(up.ID)
	p.corrupt = false
	// 清单有合法地址，分块本身也正确，但整体摘要不符。
	m := manifest{Version: 1, Bytes: 3, SHA256: digest(nil), Chunks: []string{digest(data)}}
	raw, _ := json.Marshal(m)
	if _, err := ensure(t.Context(), p, index, digest(raw), raw); err != nil {
		t.Fatal(err)
	}
	reject(digest(raw))
	// 对损坏的本地缓存重新下载。下载结束与发布之间再有人创建目标，也不能覆盖。
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if _, err := Download(ctx, p, up.ID, dst, cache, func(i, n int) { cancel() }); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, digest([]byte(up.ID+dst)), digest(data)), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = Download(t.Context(), p, up.ID, dst, cache, func(i, n int) {
		if err := os.WriteFile(dst, []byte("protected"), 0600); err != nil {
			t.Fatal(err)
		}
	})
	if !errors.Is(err, os.ErrExist) {
		t.Fatal("replaced destination", err)
	}
	if got, err := os.ReadFile(dst); err != nil || string(got) != "protected" {
		t.Fatal(err)
	}
}

func TestRejectInvalidObjects(t *testing.T) {
	data := []byte("abc")
	id := digest(data)
	for _, tc := range []struct {
		method wire.Code
		path   string
		match  []byte
	}{
		{wire.Put, target(chunk, id), nil},
		{wire.Put, target(chunk, digest(nil)), make([]byte, 16)},
		{wire.Put, target(index, id), make([]byte, 16)},
		{wire.Put, target(probe, id), make([]byte, 16)},
		{wire.Put, "/other", make([]byte, 16)},
		{wire.Delete, target(chunk, id), nil},
	} {
		format, body := byte(1), data
		if tc.method == wire.Delete {
			format, body = 0, nil
		}
		req, err := tern.NewWrite(tc.method, tc.path, format, body, tc.match)
		if err != nil {
			t.Fatal(err)
		}
		if Handle(req, func(wire.Message) wire.Message { t.Fatal("reached storage"); return wire.Message{} }).Code != wire.Denied {
			t.Fatal("expected denial")
		}
	}
	m := manifest{Version: 1, Bytes: MaxBytes, SHA256: id, Chunks: make([]string, MaxBytes/ChunkSize)}
	for i := range m.Chunks {
		m.Chunks[i] = id
	}
	raw, _ := json.Marshal(m)
	if _, err := parseManifest(raw); err != nil {
		t.Fatal(err)
	}
	m.Bytes++
	raw, _ = json.Marshal(m)
	if _, err := parseManifest(raw); err == nil {
		t.Fatal("oversized manifest")
	}
}
