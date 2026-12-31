//go:build terncompare

package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	tern "github.com/Xiaoxusheng/ternseal"
	"github.com/Xiaoxusheng/ternseal/wire"
)

func TestJournalMatrix(t *testing.T) {
	for _, group := range []bool{false, true} {
		var out bytes.Buffer
		o := options{rounds: 1, writes: 13, group: group, journalDelay: time.Millisecond}
		if err := run(t.Context(), o, &out); err != nil {
			t.Fatal(err)
		}
		rows, err := csv.NewReader(&out).ReadAll()
		if err != nil || len(rows) != 7 || len(rows[0]) != 14 || rows[0][13] != "journal_delay_ns" {
			t.Fatal("wrong journal CSV shape", err)
		}
		for i, row := range rows[1:] {
			if row[1] != []string{"tern", "http2", "grpc"}[i%3] || row[2] != strconv.FormatBool(group) ||
				row[3] != "PUT" || row[4] != "1024" || row[5] != []string{"1", "8"}[i/3] ||
				row[6] != "13" || row[12] != "1" || row[13] != "1000000" {
				t.Fatalf("wrong journal case %v", row)
			}
		}
	}
}

func TestJournalBeforeExchange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.db")
	log, err := tern.OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if log != nil {
			log.Close()
		}
	}()
	req, err := tern.NewWrite(wire.Put, target, 1, payload, nil)
	if err != nil {
		t.Fatal(err)
	}
	lost := errors.New("simulated response loss")
	var pending string
	write, err := journalWriter(log, [32]byte{1}, func(_ context.Context, m wire.Message) (wire.Message, error) {
		list, err := log.List()
		if err != nil || len(list) != 1 || list[0].State != "PENDING" || !bytes.Equal(m.Fields[wire.Op], req.Fields[wire.Op]) {
			t.Fatal("intent missing before exchange", err)
		}
		pending = list[0].Ticket
		return wire.Message{}, lost
	})
	if err != nil {
		t.Fatal(err)
	}
	ticket, _, err := write(t.Context(), req)
	if !errors.Is(err, lost) || pending == "" || ticket != pending {
		t.Fatal("lost response must leave intent pending", err)
	}
	if err = log.Close(); err != nil {
		t.Fatal(err)
	}
	log, err = tern.OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := log.Result(ticket); ok || err != nil {
		t.Fatal("lost response persisted as success", err)
	}
}
