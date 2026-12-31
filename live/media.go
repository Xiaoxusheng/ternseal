package live

import (
	"bytes"
	"context"
	"io"
	"sync"
)

const (
	maxMediaRooms   = 16
	maxMediaViewers = 64
	mediaDepth      = 16
)

// mediaHub 的零值可用。所有状态由 mu 保护，锁内不做网络 I/O 或等待观看者。
type mediaHub struct {
	mu      sync.Mutex
	rooms   map[string]*mediaRoom
	viewers int
}

// 每一场直播使用独立的 room。结束时从频道表摘除，旧观看者只排空旧场次。
type mediaRoom struct {
	topic   string
	live    bool
	end     error
	viewers map[*mediaViewer]struct{}
	chunks  [mediaDepth][]byte
	written uint64
	changed chan struct{}
}

type mediaSource struct {
	hub  *mediaHub
	room *mediaRoom
}

type mediaViewer struct {
	hub  *mediaHub
	room *mediaRoom
	read uint64
	err  error
}

func (h *mediaHub) roomLocked(topic string) (*mediaRoom, error) {
	if r := h.rooms[topic]; r != nil {
		return r, nil
	}
	if len(h.rooms) >= maxMediaRooms {
		return nil, ErrCapacity
	}
	if h.rooms == nil {
		h.rooms = make(map[string]*mediaRoom)
	}
	r := &mediaRoom{topic: topic, viewers: make(map[*mediaViewer]struct{})}
	h.rooms[topic] = r
	return r, nil
}

func (h *mediaHub) begin(topic string) (*mediaSource, error) {
	if !validTopic(topic) {
		return nil, ErrInvalid
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	r, err := h.roomLocked(topic)
	if err != nil {
		return nil, err
	}
	if r.live {
		return nil, ErrBusy
	}
	r.live = true
	return &mediaSource{hub: h, room: r}, nil
}

func (h *mediaHub) watch(topic string) (*mediaViewer, error) {
	if !validTopic(topic) {
		return nil, ErrInvalid
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.viewers >= maxMediaViewers {
		return nil, ErrCapacity
	}
	r, err := h.roomLocked(topic)
	if err != nil {
		return nil, err
	}
	// 从下一块开始接收。环形缓冲只供已加入的观看者追赶。
	v := &mediaViewer{hub: h, room: r, read: r.written}
	r.viewers[v] = struct{}{}
	h.viewers++
	return v, nil
}

func (r *mediaRoom) wakeLocked() {
	if r.changed != nil {
		close(r.changed)
		r.changed = nil
	}
}

func (s *mediaSource) push(data []byte) error {
	if len(data) == 0 || len(data) > MaxMedia {
		return ErrInvalid
	}
	s.hub.mu.Lock()
	defer s.hub.mu.Unlock()
	r := s.room
	if r == nil {
		return ErrClosed
	}
	// 绝不覆盖仍在等待的观看者所需的数据。落后超过容量时明确中止该观看者。
	for v := range r.viewers {
		if r.written-v.read >= mediaDepth {
			v.releaseLocked(ErrSlow)
		}
	}
	if len(r.viewers) > 0 {
		r.chunks[r.written%mediaDepth] = bytes.Clone(data)
		r.written++
		r.wakeLocked()
	}
	return nil
}

func (s *mediaSource) finish(err error) {
	s.hub.mu.Lock()
	defer s.hub.mu.Unlock()
	r := s.room
	if r == nil {
		return
	}
	s.room = nil
	delete(s.hub.rooms, r.topic)
	r.end = io.EOF
	if err != nil {
		r.end = ErrInterrupted
	}
	r.wakeLocked()
}

// next 取消时只结束本次等待，观看者离开须调用 close。
func (v *mediaViewer) next(ctx context.Context) ([]byte, error) {
	for {
		v.hub.mu.Lock()
		if err := ctx.Err(); err != nil {
			v.hub.mu.Unlock()
			return nil, err
		}
		if v.err != nil {
			v.hub.mu.Unlock()
			return nil, v.err
		}
		r := v.room
		if v.read != r.written {
			b := r.chunks[v.read%mediaDepth]
			v.read++
			v.hub.mu.Unlock()
			// 缓冲中的切片只读，取出后分配独立副本，避免观看者之间相互影响。
			return bytes.Clone(b), nil
		}
		if r.end != nil {
			v.releaseLocked(r.end)
			v.hub.mu.Unlock()
			return nil, r.end
		}
		if r.changed == nil {
			r.changed = make(chan struct{})
		}
		changed := r.changed
		v.hub.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-changed:
		}
	}
}

func (v *mediaViewer) close() {
	v.hub.mu.Lock()
	defer v.hub.mu.Unlock()
	v.releaseLocked(ErrClosed)
}

func (v *mediaViewer) releaseLocked(err error) {
	r := v.room
	if r == nil {
		return
	}
	v.err = err
	v.room = nil
	delete(r.viewers, v)
	v.hub.viewers--
	r.wakeLocked()
	if len(r.viewers) == 0 {
		r.chunks = [mediaDepth][]byte{}
		// 无源且无人等待的频道才由观看者回收。旧场次不能移除同名新场次。
		if !r.live && v.hub.rooms[r.topic] == r {
			delete(v.hub.rooms, r.topic)
		}
	}
}
