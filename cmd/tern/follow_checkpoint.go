package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/Xiaoxusheng/ternseal/live"
	bolt "go.etcd.io/bbolt"
)

var (
	checkpointName   = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,48}$`)
	checkpointBucket = []byte("tern-live/checkpoint-v1")
	errScopeChanged  = errors.New("live: identity, endpoint or topic changed; refusing automatic resume")
	errBadCheckpoint = errors.New("live: invalid or incomplete checkpoint")
)

func followScope(addr, topic string, leaf []byte, server [32]byte) [32]byte {
	return sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%x\x00%x", live.ALPN, addr, topic, sha256.Sum256(leaf), server)))
}

// 每个消费端独占自己的进度库。正文及证书都不落盘，只保留作用域摘要和游标。
type checkpoint struct{ db *bolt.DB }

func openCheckpoint(dir, name string, scope [32]byte) (*checkpoint, live.Cursor, error) {
	if !checkpointName.MatchString(name) {
		return nil, live.Cursor{}, live.ErrInvalid
	}
	path := filepath.Join(dir, "follow-"+name+".db")
	info, err := os.Lstat(path)
	create := errors.Is(err, os.ErrNotExist)
	if !create {
		if err != nil {
			return nil, live.Cursor{}, err
		}
		if !info.Mode().IsRegular() || info.Size() == 0 {
			return nil, live.Cursor{}, errBadCheckpoint
		}
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, live.Cursor{}, err
	}
	var pos live.Cursor
	err = db.Update(func(tx *bolt.Tx) error {
		if k, _ := tx.Cursor().First(); create && k == nil {
			bucket, e := tx.CreateBucket(checkpointBucket)
			if e != nil {
				return e
			}
			if e = bucket.Put([]byte("scope"), scope[:]); e != nil {
				return e
			}
			return bucket.Put([]byte("cursor"), nil)
		}
		bucket := tx.Bucket(checkpointBucket)
		if bucket == nil {
			return errBadCheckpoint
		}
		if !bytes.Equal(bucket.Get([]byte("scope")), scope[:]) {
			return errScopeChanged
		}
		raw := bucket.Get([]byte("cursor"))
		if raw == nil {
			return errBadCheckpoint
		}
		if len(raw) > 0 {
			p, e := live.ParseCursor(string(raw))
			if e != nil {
				return errBadCheckpoint
			}
			pos = p
		}
		return nil
	})
	if err != nil {
		return nil, live.Cursor{}, errors.Join(err, db.Close())
	}
	return &checkpoint{db}, pos, nil
}

func (c *checkpoint) save(pos live.Cursor) error {
	return c.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(checkpointBucket)
		if b == nil {
			return errBadCheckpoint
		}
		return b.Put([]byte("cursor"), []byte(pos.String()))
	})
}
