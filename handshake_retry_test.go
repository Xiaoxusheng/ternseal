package tern

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
	"github.com/quic-go/quic-go"
)

func TestHandshakeTimeoutSelection(t *testing.T) {
	idle := &quic.IdleTimeoutError{}
	timeout := &quic.HandshakeTimeoutError{}
	refused := &quic.ApplicationError{ErrorCode: 1}
	for _, err := range []error{idle, timeout, fmt.Errorf("dial: %w", timeout), errors.Join(idle, timeout)} {
		if !handshakeTimedOut(err) {
			t.Fatalf("missed %T", err)
		}
	}
	for _, err := range []error{nil, context.DeadlineExceeded, context.Canceled, refused, net.ErrClosed, errors.Join(idle, refused), errors.Join(context.Canceled, timeout)} {
		if handshakeTimedOut(err) {
			t.Fatalf("must not retry %T", err)
		}
	}
}

// 丢弃第一次建连的全部 Initial 包，仅转发使用新连接 ID 的第二次握手。
// 两次拨号必须在同一调用预算内，实际服务只应收到一次业务请求。
func TestLostInitialHandshake(t *testing.T) {
	n := lab(t)
	var writes atomic.Int32
	n.start(t, func(_ context.Context, req, res wire.Message) wire.Message {
		if req.Code == wire.Call {
			writes.Add(1)
		}
		return res
	})
	gateway, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	addr, err := net.ResolveUDPAddr("udp4", n.addr)
	if err != nil {
		t.Fatal(err)
	}
	upstream, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	done := make(chan struct{})
	defer func() {
		gateway.Close()
		upstream.Close()
		<-done
	}()
	go func() {
		defer close(done)
		var buf [65536]byte
		var first []byte
		var peer *net.UDPAddr
		var stopped chan struct{}
		defer func() {
			if stopped != nil {
				<-stopped
			}
		}()
		for {
			size, src, e := gateway.ReadFromUDP(buf[:])
			if e != nil {
				return
			}
			if peer == nil {
				// QUIC v1 Initial 的前五字节为长头标志和版本，随后是目标连接 ID 长度及内容。
				if size < 7 || buf[0]&0x80 == 0 || buf[5] == 0 || size < 6+int(buf[5]) {
					continue
				}
				id := buf[6 : 6+int(buf[5])]
				if first == nil {
					first = bytes.Clone(id)
				}
				if bytes.Equal(id, first) {
					continue
				}
				peer = src
				stopped = make(chan struct{})
				go func() {
					defer close(stopped)
					var reply [65536]byte
					for {
						count, e := upstream.Read(reply[:])
						if e != nil {
							return
						}
						if _, e = gateway.WriteToUDP(reply[:count], peer); e != nil {
							return
						}
					}
				}()
			}
			if _, e = upstream.Write(buf[:size]); e != nil {
				return
			}
		}
	}()
	ctx, cancel := context.WithTimeout(n.ctx, 16*time.Second)
	defer cancel()
	c, err := Dial(ctx, gateway.LocalAddr().String(), n.tls)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	got, err := c.RoundTrip(ctx, write(t, wire.Call, "/jobs", 3, []byte("{}"), nil))
	if err != nil || got.Code != wire.Result || writes.Load() != 1 {
		t.Fatal(got.Code, err, writes.Load())
	}
}
