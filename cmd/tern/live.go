package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"unicode/utf8"

	"github.com/Xiaoxusheng/ternseal/internal/lanpki"
	"github.com/Xiaoxusheng/ternseal/internal/localpki"
	"github.com/Xiaoxusheng/ternseal/live"
)

func listenLive(o options) (*live.Server, *live.History, error) {
	cfg, host, clients, err := serverTLS(o)
	if err != nil {
		return nil, nil, err
	}
	// 绑定实际用于握手的证书，避免换身份后静默重用旧消息。
	service := fmt.Sprintf("ternseal-live-%x", sha256.Sum256(cfg.Certificates[0].Certificate[0]))
	if o.role == "server" {
		// 存储域继续绑定最初的公开证书，换证不更换消息历史。
		anchor, e := lanpki.Fingerprint(filepath.Join(o.dir, "server.crt"))
		if e != nil {
			return nil, nil, e
		}
		service = "ternseal-live-" + anchor
	}
	history, err := live.OpenHistoryWithLimit(filepath.Join(o.dir, "live.db"), service, 0, o.maxBytes())
	if err != nil {
		return nil, nil, err
	}
	allow := func(peer *x509.Certificate, _ string, action live.Action) bool {
		if o.role == "server" {
			mode := clients.Access(clients.Principal(peer))
			return mode == lanpki.ReadWrite || mode == lanpki.ReadOnly && (action == live.Subscribe || action == live.Watch)
		}
		return len(peer.DNSNames) == 1 && peer.DNSNames[0] == localpki.ClientName
	}
	var s *live.Server
	if reg, ok := clients.(*lanpki.Registry); ok {
		s, err = live.ListenPublic(o.addr, host, cfg, history, allow, o.policy(reg))
	} else {
		s, err = live.Listen(o.addr, host, cfg, history, allow)
	}
	if err != nil {
		return nil, nil, errors.Join(err, history.Close())
	}
	return s, history, nil
}

func runLive(ctx context.Context, o options, cmd string, args []string) error {
	if cmd == "serve-live" {
		if len(args) != 0 {
			return errors.New(usage)
		}
		if o.role == "client" {
			return errors.New("client identity cannot serve")
		}
		s, history, err := listenLive(o)
		if err != nil {
			return err
		}
		fmt.Println(live.ALPN, "listening on", s.Addr())
		return errors.Join(s.Serve(ctx), history.Close())
	}
	if o.role == "server" {
		return errors.New("use the client state directory")
	}
	var after live.Cursor
	switch cmd {
	case "publish":
		if len(args) != 2 {
			return errors.New(usage)
		}
	case "subscribe":
		if len(args) != 1 && len(args) != 2 {
			return errors.New(usage)
		}
		if len(args) == 2 {
			cursor, err := live.ParseCursor(args[1])
			if err != nil {
				return err
			}
			after = cursor
		}
	default:
		if len(args) != 1 {
			return errors.New(usage)
		}
	}
	if o.reconnect {
		return followLive(ctx, o, cmd, args[0], after, os.Stdin, os.Stdout, os.Stderr)
	}
	cfg, err := clientTLS(o)
	if err != nil {
		return err
	}
	c, err := live.Dial(ctx, o.addr, cfg)
	if err != nil {
		return err
	}
	defer c.Close()
	topic := args[0]
	switch cmd {
	case "publish":
		pos, err := c.Publish(ctx, topic, []byte(args[1]))
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]string{"cursor": pos.String()})
	case "stream":
		src, err := c.OpenStream(ctx, topic)
		if err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "READY")
		return sendLive(ctx, src, os.Stdin)
	case "watch":
		v, err := c.Watch(ctx, topic)
		if err != nil {
			return err
		}
		defer v.Close()
		fmt.Fprintln(os.Stderr, "READY")
		_, err = io.Copy(os.Stdout, v)
		return err
	case "subscribe", "chat":
		sub, err := c.Subscribe(ctx, topic, after, cmd == "chat")
		if err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "READY")
		if cmd == "chat" {
			return chatLive(ctx, c, topic, sub, os.Stdin, os.Stdout)
		}
		defer sub.Close()
		for {
			if _, err := printLive(sub, os.Stdout); err != nil {
				return err
			}
		}
	}
	return errors.New(usage)
}

// 即使输入管道长时间无数据，仍能响应中断和上游断开。
func sendLive(ctx context.Context, src *live.Source, in io.Reader) error {
	done := make(chan error, 1)
	go func() {
		_, err := io.Copy(src, in)
		done <- err
	}()
	select {
	case <-ctx.Done():
		src.Abort()
		return ctx.Err()
	case <-src.Context().Done():
		src.Abort()
		return live.ErrInterrupted
	case err := <-done:
		if err != nil {
			src.Abort()
			return err
		}
		return src.Close()
	}
}

// 写出完整一行后才确认。二进制消息保持原字节，避免 JSON 替换无效 UTF-8。
func printLive(sub *live.Subscription, out io.Writer) (live.Cursor, error) {
	ev, err := sub.Next()
	if err != nil {
		return live.Cursor{}, err
	}
	if err := writeLiveEvent(ev, out); err != nil {
		return live.Cursor{}, err
	}
	return ev.Cursor, sub.Ack()
}

func writeLiveEvent(ev live.Event, out io.Writer) error {
	line := map[string]string{"cursor": ev.Cursor.String()}
	if utf8.Valid(ev.Data) {
		line["text"] = string(ev.Data)
	} else {
		line["base64"] = base64.StdEncoding.EncodeToString(ev.Data)
	}
	return json.NewEncoder(out).Encode(line)
}

type chatResult struct {
	pos live.Cursor
	err error
}

func publishLines(ctx context.Context, c *live.Client, topic string, in io.Reader) chatResult {
	var last live.Cursor
	scan := bufio.NewScanner(in)
	scan.Buffer(nil, live.MaxMessage+2) // 允许完整上限和 CRLF。
	for scan.Scan() {
		if err := ctx.Err(); err != nil {
			return chatResult{err: err}
		}
		if len(scan.Bytes()) == 0 {
			continue
		}
		pos, err := c.Publish(ctx, topic, scan.Bytes())
		if err != nil {
			return chatResult{err: err}
		}
		last = pos
	}
	return chatResult{last, scan.Err()}
}

// 订阅和发送共享一条连接。输入结束时，等最后一条自己发出的消息也输出后再退出。
func chatLive(ctx context.Context, c *live.Client, topic string, sub *live.Subscription, in io.Reader, out io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	sent := make(chan chatResult, 1)
	go func() { sent <- publishLines(ctx, c, topic, in) }()
	events := make(chan chatResult)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			pos, err := printLive(sub, out)
			select {
			case events <- chatResult{pos, err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	defer func() {
		cancel()
		sub.Close()
		<-done
	}()
	var seen, last uint64
	for sent != nil || seen < last {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case result := <-sent:
			if result.err != nil {
				return result.err
			}
			sent, last = nil, result.pos.Seq
		case result := <-events:
			if result.err != nil {
				return result.err
			}
			seen = result.pos.Seq
		}
	}
	return nil
}
