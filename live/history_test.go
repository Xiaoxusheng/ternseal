package live

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func historyForTest(t *testing.T, path string, retention int) *History {
	t.Helper()
	h, err := OpenHistory(path, "history-test", retention)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := h.Close(); err != nil {
			t.Error(err)
		}
	})
	return h
}

func TestHistoryReplayAndGap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.db")
	h := historyForTest(t, path, 3)
	zero := Cursor{}
	base, err := h.Start("alerts", zero, false)
	if err != nil || base.Seq != 0 || base.Epoch == [16]byte{} {
		t.Fatal("empty start", base, err)
	}
	other, err := h.Start("other", zero, true)
	if err != nil || other.Epoch == base.Epoch {
		t.Fatal("topic epoch", other, err)
	}
	var ids []Cursor
	for i := 1; i <= 4; i++ {
		b := []byte{byte(i)}
		cur, err := h.Publish("alerts", b)
		if err != nil || cur.Epoch != base.Epoch || cur.Seq != uint64(i) {
			t.Fatal("publish", i, cur, err)
		}
		ids = append(ids, cur)
		b[0] = 0
	}
	if got, err := h.Start("alerts", zero, true); err != nil || got != ids[3] {
		t.Fatal("tail", got, err)
	}
	if got, err := h.Start("alerts", zero, false); err != nil || got != ids[0] {
		t.Fatal("oldest", got, err)
	}
	future := ids[3]
	future.Seq++
	foreign := historyForTest(t, filepath.Join(t.TempDir(), "history.db"), 0)
	otherDB, err := foreign.Publish("alerts", []byte("foreign"))
	if err != nil {
		t.Fatal(err)
	}
	// 让跨主题和跨库的序号都落在窗口内，单独检验 Epoch。
	otherTopic := Cursor{Epoch: other.Epoch, Seq: ids[1].Seq}
	for _, bad := range []Cursor{base, otherTopic, future, otherDB, {Seq: 1}} {
		if _, err := h.Start("alerts", bad, false); !errors.Is(err, ErrGap) {
			t.Fatal("start should reject cursor", bad, err)
		}
		if got, ch, err := h.Next("alerts", bad); !errors.Is(err, ErrGap) || ch != nil || got.Data != nil {
			t.Fatal("next should reject cursor", bad, err)
		}
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if mismatch, err := OpenHistory(path, "unrelated", 1); err == nil {
		mismatch.Close()
		t.Fatal("opened another service's history")
	}
	h = historyForTest(t, path, 3)
	if got, err := h.Start("other", zero, true); err != nil || got != other {
		t.Fatal("changed empty topic epoch", got, err)
	}
	for i := 1; i < len(ids); i++ {
		cursor := ids[i-1]
		if got, err := h.Start("alerts", cursor, false); err != nil || got != cursor {
			t.Fatal("resume", got, err)
		}
		// 返回的切片可独立修改，不得引用数据库映射或复用上次返回的缓冲区。
		for range 2 {
			got, ch, err := h.Next("alerts", cursor)
			if err != nil || ch != nil || got.Cursor != ids[i] || !bytes.Equal(got.Data, []byte{byte(i + 1)}) {
				t.Fatal("unexpected event", i, got, err)
			}
			got.Data[0] = 0
		}
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	h = historyForTest(t, path, 1)
	if _, err := h.Start("alerts", ids[1], false); !errors.Is(err, ErrGap) {
		t.Fatal("old cursor after shrinking", err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	h = historyForTest(t, path, 4)
	if got, err := h.Start("alerts", zero, false); err != nil || got != ids[2] {
		t.Fatal("expanded window invented history", got, err)
	}
	if got, err := h.Publish("alerts", []byte("next")); err != nil || got.Seq != 5 || got.Epoch != base.Epoch {
		t.Fatal("sequence after reopen", got, err)
	}
}

func TestHistoryLimitsAndClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.db")
	for _, bad := range []int{-1, 1025} {
		if h, err := OpenHistory(path, "test", bad); !errors.Is(err, ErrInvalid) {
			t.Fatal("bad retention", h, err)
		}
	}
	h := historyForTest(t, path, 0)
	if h.keep != 256 {
		t.Fatal("default retention", h.keep)
	}
	for _, bad := range [][]byte{nil, {}, make([]byte, MaxMessage+1)} {
		if _, err := h.Publish("news", bad); !errors.Is(err, ErrInvalid) {
			t.Fatal("bad length", len(bad), err)
		}
	}
	if _, err := h.Publish("", []byte("x")); !errors.Is(err, ErrInvalid) {
		t.Fatal("empty topic", err)
	}
	if _, err := h.Start("news", Cursor{Seq: 1}, true); !errors.Is(err, ErrInvalid) {
		t.Fatal("mixed start modes", err)
	}
	for i := 0; i < 70; i++ {
		name := fmt.Sprintf("empty%d", i)
		cur, err := h.Start(name, Cursor{}, false)
		if err != nil {
			t.Fatal(err)
		}
		if got, ch, err := h.Next(name, cur); err != nil || ch == nil || got.Data != nil {
			t.Fatal("empty topic", err)
		}
	}
	for i := 0; i < 64; i++ {
		if c, err := h.Publish(fmt.Sprintf("device%d", i), []byte("ok")); err != nil || c.Seq != 1 {
			t.Fatal("unexpected topic limit", i, err)
		}
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	h = historyForTest(t, path, 0)
	if _, err := h.Publish("overflow", []byte("x")); !errors.Is(err, ErrCapacity) {
		t.Fatal("missing topic limit", err)
	}
	cur, err := h.Publish("device0", make([]byte, MaxMessage))
	if err != nil || cur.Seq != 2 {
		t.Fatal("existing topic at capacity", err)
	}
	_, wait, err := h.Next("device0", cur)
	if err != nil || wait == nil {
		t.Fatal("expected wait", err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-wait:
	default:
		t.Fatal("close did not wake subscriber")
	}
	if _, err := h.Start("device0", Cursor{}, false); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	if _, _, err := h.Next("device0", cur); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	if _, err := h.Publish("device0", []byte("x")); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

func TestHistoryConcurrent(t *testing.T) {
	h := historyForTest(t, filepath.Join(t.TempDir(), "history.db"), 0)
	const total = 24
	cursor, err := h.Start("news", Cursor{}, true)
	if err != nil {
		t.Fatal(err)
	}
	_, wait, err := h.Next("news", cursor)
	if err != nil || wait == nil {
		t.Fatal("expected wait", err)
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range total {
		wg.Go(func() {
			<-start
			if _, err := h.Publish("news", []byte{byte(i)}); err != nil {
				t.Error(err)
			}
		})
	}
	defer wg.Wait()
	close(start)
	deadline := time.After(10 * time.Second)
	seen := make(map[byte]bool)
	for len(seen) < total {
		if wait != nil {
			select {
			case <-wait:
			case <-deadline:
				t.Fatal("missed notification", cursor.Seq)
			}
		}
		var ev Event
		ev, wait, err = h.Next("news", cursor)
		if err != nil {
			t.Fatal(err)
		}
		if wait != nil {
			continue
		}
		if len(ev.Data) != 1 || seen[ev.Data[0]] || ev.Cursor.Seq != cursor.Seq+1 || ev.Cursor.Epoch != cursor.Epoch {
			t.Fatal("missing or duplicate event", ev)
		}
		seen[ev.Data[0]] = true
		cursor = ev.Cursor
	}
}

func TestHistoryRefuseIncompleteFile(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.db")
	if err := os.WriteFile(empty, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if h, err := OpenHistory(empty, "test", 0); err == nil {
		h.Close()
		t.Fatal("unexpected initialization")
	}
	if st, err := os.Stat(empty); err != nil || st.Size() != 0 {
		t.Fatal("existing empty file modified", err)
	}
	path := filepath.Join(dir, "history.db")
	h := historyForTest(t, path, 3)
	for range 3 {
		if _, err := h.Publish("news", []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(historyTopics).Bucket([]byte("news")).Delete(historyKey(2))
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if h, err := OpenHistory(path, "history-test", 0); err == nil {
		h.Close()
		t.Fatal("accepted hole in history")
	}
}
