package tern

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Xiaoxusheng/ternseal/wire"
)

var groupSoak = flag.Duration("tern-group-soak", 0, "opt in to a sustained concurrent loopback workload, e.g. 24h30m")

// TestGroupSoak 在一条连接上每分钟并发执行 8 个双端持久化写入。
// 只操作测试框架创建的临时库。计时包含最后一轮，首笔回执过期后仍须支持本地读取。
func TestGroupSoak(t *testing.T) {
	if *groupSoak <= 0 {
		t.Skip("use -args -tern-group-soak=24h30m with a longer test timeout")
	}
	n := labFor(t, *groupSoak+time.Minute)
	n.groupCommit = true
	n.start(t, nil)
	c, j := n.client(t), n.journal(t)
	const parallel = 8
	type receipt struct {
		id      string
		version []byte
	}
	var previous [parallel]receipt
	var first receipt
	var firstTime time.Time
	expiration := "not_due"
	if *groupSoak >= 24*time.Hour+2*time.Minute {
		expiration = "pending"
	}
	size := func(name string) int64 {
		info, err := os.Stat(filepath.Join(n.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return info.Size()
	}
	start := time.Now()
	tick := min(time.Minute, max(time.Second, *groupSoak/2))
	deadline := start.Add(*groupSoak)
	for round := 1; ; round++ {
		due := start.Add(time.Duration(round-1) * tick)
		if due.After(deadline) {
			due = deadline
		}
		time.Sleep(time.Until(due))
		if time.Since(due) >= tick {
			t.Fatalf("missed cycle %d", round)
		}
		ctx, cancel := context.WithTimeout(n.ctx, 15*time.Second)
		var wg sync.WaitGroup
		for i := range parallel {
			wg.Go(func() {
				path := fmt.Sprintf("/soak/%d", i)
				body := []byte(fmt.Sprintf("%01024d", round))
				req, err := NewWrite(wire.Put, path, 1, body, nil)
				if err != nil {
					t.Error(err)
					return
				}
				id, err := j.Prepare(c, req)
				if err != nil {
					t.Error(err)
					return
				}
				saved, err := j.Send(ctx, c, id)
				if err != nil || saved.Code != wire.Stored {
					t.Errorf("cycle %d lane %d: PUT %s, %v", round, i, saved.Code, err)
					return
				}
				v := saved.Fields[wire.Version]
				prev := previous[i]
				current, err := c.Read(ctx, path)
				if err != nil || current.Code != wire.Value {
					t.Errorf("cycle %d lane %d: READ %s, %v", round, i, current.Code, err)
					return
				}
				if len(v) != 16 || bytes.Equal(prev.version, v) || !bytes.Equal(current.Fields[wire.Version], v) || !bytes.Equal(current.Body, body) {
					t.Errorf("cycle %d lane %d: wrong value or version", round, i)
					return
				}
				previous[i] = receipt{id, v}
				if round == 1 {
					prev = previous[i]
				}
				check, err := j.Check(ctx, c, prev.id)
				if err != nil || check.Code != wire.Stored || !bytes.Equal(check.Fields[wire.Version], prev.version) {
					t.Errorf("cycle %d lane %d: wrong receipt %s, %v", round, i, check.Code, err)
				}
			})
		}
		wg.Wait()
		cancel()
		if t.Failed() {
			t.FailNow()
		}
		if round == 1 {
			first, firstTime = previous[0], time.Now()
		}
		if expiration == "pending" && time.Since(firstTime) >= 24*time.Hour+time.Minute {
			check, err := j.Check(n.ctx, c, first.id)
			expect(t, check, err, wire.Expired)
			local, ok, err := j.Result(first.id)
			expect(t, local, err, wire.Stored)
			if !ok || !bytes.Equal(local.Fields[wire.Version], first.version) {
				t.Fatal("lost local receipt after server expiration")
			}
			expiration = "verified"
		}
		t.Logf("SOAK round=%d elapsed_s=%.3f writes=%d reads=%d checks=%d client_bytes=%d server_bytes=%d expiration=%s",
			round, time.Since(start).Seconds(), round*parallel, round*parallel, round*parallel, size("client.db"), size("server.db"), expiration)
		if !due.Before(deadline) {
			break
		}
	}
	if expiration == "pending" {
		t.Fatal("missing expiration verification")
	}
}
