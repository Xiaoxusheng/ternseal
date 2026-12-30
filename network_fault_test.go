package tern

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
)

// 每个用例独享一个回环 UDP 中继。仅转发测试客户端与测试服务的密文数据报。
// 下行按服务端源地址区分，连接握手完成后再开启丢包。
type datagramFault struct {
	mu       sync.Mutex
	every    uint64
	upload   datagramCount
	download datagramCount
}

type datagramCount struct {
	seen, dropped uint64
}

func (f *datagramFault) enable(every uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.every = every
}

func (f *datagramFault) drop(counts *datagramCount) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.every == 0 {
		return false
	}
	counts.seen++
	if counts.seen%f.every != 0 {
		return false
	}
	counts.dropped++
	return true
}

func (f *datagramFault) relay(t *testing.T, n *testNet) {
	t.Helper()
	server := netip.MustParseAddrPort(n.addr)
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	n.addr = sock.LocalAddr().String()
	done := make(chan struct{})
	t.Cleanup(func() {
		sock.Close()
		<-done
	})
	go func() {
		defer close(done)
		var data [65536]byte
		var client netip.AddrPort
		for {
			size, src, err := sock.ReadFromUDPAddrPort(data[:])
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					t.Error(err)
				}
				return
			}
			dest, counts := server, &f.upload
			if src == server {
				if !client.IsValid() {
					continue
				}
				dest, counts = client, &f.download
			} else {
				client = src
			}
			if f.drop(counts) {
				continue
			}
			if _, err := sock.WriteToUDPAddrPort(data[:size], dest); err != nil && !errors.Is(err, net.ErrClosed) {
				t.Error(err)
				return
			}
		}
	}()
}

func (f *datagramFault) restore(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	interval := f.every
	f.every = 0
	f.mu.Unlock()
	for direction, count := range map[string]*datagramCount{"upload": &f.upload, "download": &f.download} {
		seen, dropped := count.seen, count.dropped
		t.Logf("%s UDP datagrams dropped=%d total=%d", direction, dropped, seen)
		if dropped == 0 || dropped != seen/interval {
			t.Fatalf("invalid %s loss pattern, expected one in %d", direction, interval)
		}
	}
}

func TestQUICPacketLoss(t *testing.T) {
	n := lab(t)
	n.start(t, nil)
	var fault datagramFault
	fault.relay(t, n)
	c, j := n.client(t), n.journal(t)
	req := job(t)
	req.Body = append([]byte("{\"data\":\""), bytes.Repeat([]byte{'x'}, 128<<10)...)
	req.Body = append(req.Body, '"', '}')
	id, err := j.Prepare(c, req)
	if err != nil {
		t.Fatal(err)
	}
	// 两个方向独立计数，每 10 个数据报丢弃 1 个，覆盖大请求和大响应。
	fault.enable(10)
	m, err := j.Send(n.ctx, c, id)
	expect(t, m, err, wire.Result)
	if string(m.Body) != "{\"job\":1}" {
		t.Fatalf("invalid job receipt %s", m.Body)
	}
	m, err = c.Read(n.ctx, "/jobs/1")
	expect(t, m, err, wire.Value)
	if !bytes.Equal(m.Body, req.Body) {
		t.Fatal("task body changed after packet loss")
	}
	m, err = j.Check(n.ctx, c, id)
	expect(t, m, err, wire.Result)
	m, err = c.Read(n.ctx, "/jobs/2")
	expect(t, m, err, wire.Missing)
	fault.restore(t)
}

func TestQUICBlackout(t *testing.T) {
	n := lab(t)
	var fault datagramFault
	var calls, checks atomic.Int32
	n.start(t, func(_ context.Context, req, m wire.Message) wire.Message {
		switch req.Code {
		case wire.Call:
			calls.Add(1)
			// 此时事务已提交，响应还没有离开服务器。
			fault.enable(1)
		case wire.Check:
			checks.Add(1)
		}
		return m
	})
	fault.relay(t, n)
	c, j := n.client(t), n.journal(t)
	id, err := j.Prepare(c, job(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(n.ctx, time.Second)
	_, err = j.Send(ctx, c, id)
	cancel()
	if err == nil || calls.Load() != 1 {
		t.Fatalf("expected response loss after commit, got %v", err)
	}
	// 主动验证反向链路也已断开，期间不能将未决票号当成已失败或已完成。
	ctx, cancel = context.WithTimeout(n.ctx, 250*time.Millisecond)
	_, err = j.Check(ctx, c, id)
	cancel()
	if err == nil || checks.Load() != 0 {
		t.Fatal("CHECK passed through the blackout")
	}
	items, err := j.List()
	if err != nil || len(items) != 1 || items[0].State != "PENDING" {
		t.Fatal("lost pending intent", items, err)
	}
	fault.restore(t)
	m, err := j.Resume(n.ctx, c, id)
	expect(t, m, err, wire.Result)
	if string(m.Body) != "{\"job\":1}" || calls.Load() != 1 || checks.Load() == 0 {
		t.Fatalf("unexpected recovery: %s CALL=%d CHECK=%d", m.Body, calls.Load(), checks.Load())
	}
	m, err = c.Read(n.ctx, "/jobs/2")
	expect(t, m, err, wire.Missing)
}
