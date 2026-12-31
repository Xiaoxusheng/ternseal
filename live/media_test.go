package live

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"testing"
	"testing/synctest"
	"time"
)

func mediaTestWatch(t *testing.T, h *mediaHub, topic string) *mediaViewer {
	t.Helper()
	v, err := h.watch(topic)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.close)
	return v
}

func mediaTestBegin(t *testing.T, h *mediaHub, topic string) *mediaSource {
	t.Helper()
	s, err := h.begin(topic)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.finish(nil) })
	return s
}

func mediaTestNext(t *testing.T, v *mediaViewer, want []byte, wantErr error) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	got, err := v.next(ctx)
	if !errors.Is(err, wantErr) || !bytes.Equal(got, want) {
		t.Fatalf("next = %x, %v; want %x, %v", got, err, want, wantErr)
	}
	return got
}

func TestMediaFanoutAndIndependentSessions(t *testing.T) {
	var h mediaHub
	early := mediaTestWatch(t, &h, "camera")
	source := mediaTestBegin(t, &h, "camera")
	if _, err := h.begin("camera"); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	data := []byte{1}
	if err := source.push(data); err != nil {
		t.Fatal(err)
	}
	late := mediaTestWatch(t, &h, "camera")
	data[0] = 2
	if err := source.push(data); err != nil {
		t.Fatal(err)
	}
	data[0] = 3
	source.finish(nil)
	// 旧订阅尚未排空，立即复用频道名。旧场次的尾部和结束状态不能被新源覆盖。
	replacement := mediaTestBegin(t, &h, "camera")
	if err := replacement.push([]byte{3}); err != nil {
		t.Fatal(err)
	}
	current := mediaTestWatch(t, &h, "camera")
	source.finish(io.ErrUnexpectedEOF)
	if err := source.push(data); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	mediaTestNext(t, early, []byte{1}, nil)
	mediaTestNext(t, early, []byte{2}, nil)[0] = 42
	mediaTestNext(t, late, []byte{2}, nil)
	mediaTestNext(t, early, nil, io.EOF)
	mediaTestNext(t, late, nil, io.EOF)
	if _, err := h.begin("camera"); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	if err := replacement.push([]byte{4}); err != nil {
		t.Fatal(err)
	}
	replacement.finish(io.ErrUnexpectedEOF)
	mediaTestNext(t, current, []byte{4}, nil)
	mediaTestNext(t, current, nil, ErrInterrupted)
	if len(h.rooms) != 0 || h.viewers != 0 {
		t.Fatal("leaked media session")
	}
}

func TestMediaSlowViewer(t *testing.T) {
	var h mediaHub
	s := mediaTestBegin(t, &h, "camera")
	slow := mediaTestWatch(t, &h, "camera")
	exact := mediaTestWatch(t, &h, "camera")
	fast := mediaTestWatch(t, &h, "camera")
	for i := 0; i < mediaDepth*3; i++ {
		if i == mediaDepth {
			for j := 0; j < mediaDepth; j++ {
				mediaTestNext(t, exact, []byte{byte(j)}, nil)
			}
			exact.close()
		}
		b := []byte{byte(i)}
		if err := s.push(b); err != nil {
			t.Fatal(err)
		}
		mediaTestNext(t, fast, b, nil)
	}
	if h.viewers != 1 {
		t.Fatal("slow viewer still occupies a slot")
	}
	mediaTestNext(t, slow, nil, ErrSlow)
	slow.close()
	s.finish(nil)
	mediaTestNext(t, fast, nil, io.EOF)
}

func TestMediaWaitAndCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var h mediaHub
		v := mediaTestWatch(t, &h, "camera")
		wait := func(ctx context.Context) <-chan error {
			done := make(chan error, 1)
			go func() { _, err := v.next(ctx); done <- err }()
			synctest.Wait()
			select {
			case err := <-done:
				t.Fatalf("unexpected early return: %v", err)
			default:
			}
			return done
		}
		ctx, cancel := context.WithCancel(t.Context())
		pending := wait(ctx)
		cancel()
		if err := <-pending; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		// 取消一次等待不会取消整个观看者。
		pending = wait(t.Context())
		s := mediaTestBegin(t, &h, "camera")
		if err := s.push([]byte{1}); err != nil {
			t.Fatal(err)
		}
		if err := <-pending; err != nil {
			t.Fatal(err)
		}
		pending = wait(t.Context())
		v.close()
		v.close()
		if err := <-pending; !errors.Is(err, ErrClosed) {
			t.Fatal(err)
		}
		v = mediaTestWatch(t, &h, "camera")
		pending = wait(t.Context())
		s.finish(nil)
		if err := <-pending; !errors.Is(err, io.EOF) {
			t.Fatal(err)
		}
	})
}

func TestMediaLimits(t *testing.T) {
	var h mediaHub
	if _, err := h.watch(""); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := h.begin(""); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	var waiting []*mediaViewer
	for i := 0; i < maxMediaRooms; i++ {
		waiting = append(waiting, mediaTestWatch(t, &h, fmt.Sprintf("cam-%d", i)))
	}
	if _, err := h.begin("extra"); !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
	s := mediaTestBegin(t, &h, "cam-0")
	if err := s.push(nil); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err := s.push(make([]byte, MaxMedia+1)); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err := s.push(make([]byte, MaxMedia)); err != nil {
		t.Fatal(err)
	}
	for len(waiting) < maxMediaViewers {
		waiting = append(waiting, mediaTestWatch(t, &h, "cam-0"))
	}
	if _, err := h.watch("cam-0"); !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
	for _, v := range waiting {
		v.close()
	}
	if len(h.rooms) != 1 || h.viewers != 0 {
		t.Fatal("idle channel or viewer leaked")
	}
	s.finish(nil)
	if len(h.rooms) != 0 {
		t.Fatal("source slot leaked")
	}
	mediaTestBegin(t, &h, "extra")
}
