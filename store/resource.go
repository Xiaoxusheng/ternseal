package store

import (
	"bytes"
	"encoding/binary"
	"strconv"

	"github.com/Xiaoxusheng/ternseal/wire"
	bolt "go.etcd.io/bbolt"
)

// 先执行版本和存在性判断，再执行应用策略。确定性失败也要保存回执。
func apply(tx *bolt.Tx, id Identity, req wire.Message) (wire.Message, error) {
	if req.Code == wire.Call {
		if fileTenant(tx, id.Tenant) {
			return status(wire.Rejected), nil
		}
		return createJob(tx, id, req)
	}
	target := req.Fields[wire.Target]
	key := resourceKey(id, target)
	table := tx.Bucket(resources)
	if match := req.Fields[wire.Match]; match != nil {
		old, err := readValue(tx, key)
		if err != nil {
			return wire.Message{}, err
		}
		version := old.Fields[wire.Version]
		if old.Code == wire.Missing {
			version = make([]byte, 16)
		}
		if !bytes.Equal(match, version) {
			return status(wire.Stale), nil
		}
	} else if req.Code == wire.Delete && table.Get(key) == nil {
		return status(wire.Missing), nil
	}
	if bytes.Equal(target, []byte("/jobs")) || bytes.HasPrefix(target, []byte("/jobs/")) {
		return status(wire.Rejected), nil
	}
	var quota fileQuota
	if fileTenant(tx, id.Tenant) {
		if !validFilePut(tx, id, req) {
			return status(wire.Rejected), nil
		}
		var err error
		quota, err = loadQuota(tx, id.Tenant)
		if err != nil {
			return wire.Message{}, err
		}
		fits, err := quota.fits(tx, id, uint64(len(req.Body)))
		if err != nil {
			return wire.Message{}, err
		}
		if !fits {
			return status(wire.Busy), nil
		}
	}
	if req.Code == wire.Delete {
		return status(wire.Removed), table.Delete(key)
	}
	v, err := saveValue(table, key, req)
	if err != nil {
		return wire.Message{}, err
	}
	if quota.limit != 0 {
		quota.used += uint64(len(req.Body))
		if err := quota.save(tx, id.Tenant); err != nil {
			return wire.Message{}, err
		}
	}
	return wire.Message{Code: wire.Stored, Fields: map[byte][]byte{wire.Version: v}}, nil
}

// 新版本使用持久序号，删除、重建、相同内容覆写均不重用。
func saveValue(table *bolt.Bucket, key []byte, req wire.Message) ([]byte, error) {
	sequence, err := table.NextSequence()
	if err != nil {
		return nil, err
	}
	if sequence == 0 {
		return nil, errHistory
	}
	v := make([]byte, 16)
	binary.BigEndian.PutUint64(v[8:], sequence)
	value := wire.Message{Code: wire.Value, Fields: map[byte][]byte{
		wire.Version: v, wire.Format: req.Fields[wire.Format],
	}, Body: req.Body}
	encoded, err := wire.Encode(value)
	if err != nil {
		return nil, err
	}
	return v, table.Put(key, encoded)
}

// CALL /jobs 仅登记任务，READ /jobs/{id} 返回提交的原始 JSON 对象。
// 任务计数器、任务内容和调用回执三者共用同一事务。
func createJob(tx *bolt.Tx, id Identity, req wire.Message) (wire.Message, error) {
	if string(req.Fields[wire.Target]) != "/jobs" || req.Fields[wire.Format][0] != 3 ||
		!bytes.HasPrefix(bytes.TrimSpace(req.Body), []byte("{")) {
		return status(wire.Rejected), nil
	}
	counters := tx.Bucket(jobs)
	tenant := []byte(id.Tenant)
	var prev uint64
	if b := counters.Get(tenant); b != nil {
		if len(b) != 8 {
			return wire.Message{}, errHistory
		}
		prev = binary.BigEndian.Uint64(b)
	}
	if prev >= (1<<53)-1 {
		return wire.Message{}, errHistory
	}
	next := prev + 1
	jobID := strconv.FormatUint(next, 10)
	key := resourceKey(id, []byte("/jobs/"+jobID))
	table := tx.Bucket(resources)
	if table.Get(key) != nil {
		return wire.Message{}, errHistory
	}
	if err := counters.Put(tenant, binary.BigEndian.AppendUint64(nil, next)); err != nil {
		return wire.Message{}, err
	}
	if _, err := saveValue(table, key, req); err != nil {
		return wire.Message{}, err
	}
	return wire.Message{
		Code: wire.Result, Fields: map[byte][]byte{wire.Format: {3}},
		Body: []byte("{\"job\":" + jobID + "}"),
	}, nil
}
