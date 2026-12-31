package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Xiaoxusheng/ternseal/live"
)

var gatewayName = regexp.MustCompile("^[a-zA-Z0-9._-]{1,96}$")

func gatewayStatus(err error) int {
	switch {
	case errors.Is(err, live.ErrInvalid):
		return http.StatusBadRequest
	case errors.Is(err, live.ErrDenied):
		return http.StatusForbidden
	case errors.Is(err, live.ErrGap):
		return http.StatusConflict
	case errors.Is(err, live.ErrCapacity), errors.Is(err, live.ErrSlow):
		return http.StatusTooManyRequests
	default:
		return http.StatusBadGateway
	}
}

// 每个浏览器操作使用单独的后端连接，超时及撤权不会误伤其他请求。
// 不将用户提供的地址、身份或头部转交给 QUIC 服务。
func (g *gateway) proxy(w http.ResponseWriter, r *http.Request) {
	path, ok := strings.CutPrefix(r.URL.Path, "/api/")
	op, name, found := strings.Cut(path, "/")
	if !ok || !found || (op != "publish" && op != "events" && op != "watch") {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if !gatewayName.MatchString(name) || name == "." || name == ".." {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if (op == "publish" && r.Method != "POST") || (op != "publish" && r.Method != "GET") {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var body []byte
	var after live.Cursor
	ctx := r.Context()
	if op == "publish" {
		mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mt != "text/plain" || (params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, live.MaxMessage))
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		if err != nil || len(data) == 0 || !utf8.Valid(data) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		body = data
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
	} else if r.ContentLength != 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if ids := r.Header.Values("Last-Event-ID"); len(ids) > 0 {
		if len(ids) != 1 || op != "events" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		pos, err := live.ParseCursor(ids[0])
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		after = pos
	}
	cfg, err := clientTLS(g.options)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	dialing, cancel := context.WithTimeout(ctx, 7*time.Second)
	c, err := live.Dial(dialing, g.options.addr, cfg)
	cancel()
	if err != nil {
		w.WriteHeader(gatewayStatus(err))
		return
	}
	defer c.Close()
	switch op {
	case "publish":
		pos, err := c.Publish(ctx, name, body)
		if err != nil {
			w.WriteHeader(gatewayStatus(err))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"cursor": pos.String()})
	case "events":
		sub, err := c.Subscribe(ctx, name, after, false)
		if err != nil {
			w.WriteHeader(gatewayStatus(err))
			return
		}
		defer sub.Close()
		gatewayEvents(ctx, w, sub)
	case "watch":
		viewer, err := c.Watch(ctx, name)
		if err != nil {
			w.WriteHeader(gatewayStatus(err))
			return
		}
		defer viewer.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		if err := gatewayWrite(w, nil); err != nil {
			return
		}
		buf := make([]byte, live.MaxMedia)
		for {
			n, err := viewer.Read(buf)
			if n > 0 && gatewayWrite(w, buf[:n]) != nil {
				return
			}
			if err == io.EOF {
				return
			}
			// 响应头已经发出，截断 HTTP 流表示非正常结束。
			if err != nil {
				panic(http.ErrAbortHandler)
			}
		}
	}
}

func gatewayWrite(w http.ResponseWriter, b []byte) error {
	rc := http.NewResponseController(w)
	if err := rc.SetWriteDeadline(time.Now().Add(8 * time.Second)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	defer rc.SetWriteDeadline(time.Time{})
	if len(b) > 0 {
		if _, err := w.Write(b); err != nil {
			return err
		}
	}
	return rc.Flush()
}

func gatewayEvent(ev live.Event) []byte {
	id := ev.Cursor.String()
	data := map[string]string{"cursor": id}
	if utf8.Valid(ev.Data) {
		data["text"] = string(ev.Data)
	} else {
		data["base64"] = base64.StdEncoding.EncodeToString(ev.Data)
	}
	var b bytes.Buffer
	b.WriteString("id: " + id + "\ndata: ")
	json.NewEncoder(&b).Encode(data)
	b.WriteByte('\n')
	return b.Bytes()
}

func gatewayEvents(ctx context.Context, w http.ResponseWriter, sub *live.Subscription) {
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("X-Accel-Buffering", "no")
	if gatewayWrite(w, []byte(": ready\n\n")) != nil {
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	events := make(chan []byte)
	flushed := make(chan struct{})
	done := make(chan struct{})
	// 只让读取协程操作 Next 和 Ack。HTTP 侧在等待期间仍能发送心跳。
	go func() {
		defer close(done)
		for {
			ev, err := sub.Next()
			if err != nil {
				code := "interrupted"
				if errors.Is(err, live.ErrGap) {
					code = "history_gap"
				}
				if errors.Is(err, live.ErrDenied) {
					code = "denied"
				}
				select {
				case events <- []byte("event: stopped\ndata: " + code + "\n\n"):
				case <-ctx.Done():
				}
				return
			}
			select {
			case events <- gatewayEvent(ev):
			case <-ctx.Done():
				return
			}
			select {
			case <-flushed:
				if sub.Ack() != nil {
					return
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	defer func() { cancel(); sub.Close(); <-done }()
	tick := time.NewTicker(12 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			if gatewayWrite(w, []byte(": keepalive\n\n")) != nil {
				return
			}
		case data := <-events:
			if gatewayWrite(w, data) != nil {
				return
			}
			select {
			case flushed <- struct{}{}:
			case <-done:
				return
			case <-ctx.Done():
				return
			}
		case <-done:
			return
		case <-ctx.Done():
			return
		}
	}
}
