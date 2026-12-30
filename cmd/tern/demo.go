package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/Xiaoxusheng/ternseal"
	"github.com/Xiaoxusheng/ternseal/wire"
)

// demo 独立运行，不读写正式证书、端口或数据库。
func demo(parent context.Context) (err error) {
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	dir, err := os.MkdirTemp("", "tern-demo-*")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	if err = initialize(dir); err != nil {
		return err
	}
	o := options{dir: dir, addr: "127.0.0.1:0"}
	s, db, err := listen(o)
	if err != nil {
		return err
	}
	o.addr = s.Addr().String()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	defer func() { cancel(); err = errors.Join(err, <-done, db.Close()) }()
	fmt.Println(tern.ALPN, "QUIC v1 + mTLS", o.addr)
	j, err := openJournal(dir)
	if err != nil {
		return err
	}
	defer j.Close()
	c, err := dial(ctx, o)
	if err != nil {
		return err
	}
	defer c.Close()
	step := func(action string, r wire.Message, e error, expected wire.Code) error {
		if e != nil {
			return fmt.Errorf("%s: %w", action, e)
		}
		if r.Code != expected {
			return fmt.Errorf("%s: got %s, want %s", action, r.Code, expected)
		}
		fmt.Printf("%-24s %s %s\n", action, r.Code, r.Body)
		return nil
	}
	send := func(client *tern.Client, action string, m wire.Code, path string, f byte, data, match []byte, want wire.Code) (string, wire.Message, error) {
		req, e := tern.NewWrite(m, path, f, data, match)
		if e != nil {
			return "", wire.Message{}, e
		}
		key, e := j.Prepare(client, req)
		if e != nil {
			return "", wire.Message{}, e
		}
		r, e := j.Send(ctx, client, key)
		return key, r, step(action, r, e, want)
	}
	_, stored, err := send(c, "PUT /hello", wire.Put, "/hello", 2, []byte("hello from Tern"), make([]byte, 16), wire.Stored)
	if err != nil {
		return err
	}
	r, err := c.Read(ctx, "/hello")
	if e := step("READ /hello", r, err, wire.Value); e != nil {
		return e
	}
	_, _, err = send(c, "DELETE /hello", wire.Delete, "/hello", 0, nil, stored.Fields[wire.Version], wire.Removed)
	if err != nil {
		return err
	}
	job := []byte("{\"kind\":\"export\"}")
	id, result, err := send(c, "CALL /jobs", wire.Call, "/jobs", 3, job, nil, wire.Result)
	if err != nil {
		return err
	}
	if err = c.Close(); err != nil {
		return err
	}
	next, err := dial(ctx, o)
	if err != nil {
		return err
	}
	defer next.Close()
	r, err = j.Check(ctx, next, id)
	if e := step("CHECK after reconnect", r, err, wire.Result); e != nil {
		return e
	}
	if !bytes.Equal(r.Body, result.Body) {
		return errors.New("receipt changed")
	}
	other, err := tern.NewWrite(wire.Call, "/jobs", 3, job, nil)
	if err != nil {
		return err
	}
	id, err = j.Prepare(next, other)
	if err != nil {
		return err
	}
	r, err = j.Check(ctx, next, id)
	if e := step("CHECK pending", r, err, wire.Unseen); e != nil {
		return e
	}
	r, err = j.Seal(ctx, next, id)
	if e := step("SEAL pending", r, err, wire.Sealed); e != nil {
		return e
	}
	// 用底层接口模拟封存前已离开客户端、封存后才到达的请求。
	r, err = next.RoundTrip(ctx, other)
	if e := step("late CALL", r, err, wire.Sealed); e != nil {
		return e
	}
	r, err = next.Read(ctx, "/jobs/2")
	if e := step("READ /jobs/2", r, err, wire.Missing); e != nil {
		return e
	}
	fmt.Println("PASS")
	return nil
}
