package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLoopbackMatrix(t *testing.T) {
	for _, group := range []bool{false, true} {
		t.Run(fmt.Sprintf("group=%t", group), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			var out bytes.Buffer
			if err := run(ctx, options{rounds: 1, reads: 17, writes: 11, group: group}, &out); err != nil {
				t.Fatal(err)
			}
			rows, err := csv.NewReader(&out).ReadAll()
			if err != nil || len(rows) != 13 || len(rows[0]) != 13 {
				t.Fatal("wrong CSV shape", len(rows), err)
			}
			cases := make(map[string]bool)
			for _, row := range rows[1:] {
				key := strings.Join([]string{row[1], row[3], row[5]}, "/")
				if cases[key] || row[0] != "1" || row[2] != strconv.FormatBool(group) ||
					row[4] != "1024" || row[6] != map[string]string{"READ": "17", "PUT": "11"}[row[3]] || row[12] != "1" {
					t.Fatalf("invalid or duplicate row: %v", row)
				}
				cases[key] = true
				var prev float64
				for i := 7; i <= 11; i++ {
					v, err := strconv.ParseFloat(row[i], 64)
					if err != nil || !(v > 0) || (i > 9 && v < prev) {
						t.Fatalf("invalid timing: %v", row)
					}
					prev = v
				}
			}
			for _, protocol := range []string{"tern", "http2", "grpc"} {
				for _, method := range []string{"READ", "PUT"} {
					for _, workers := range []string{"1", "8"} {
						if key := protocol + "/" + method + "/" + workers; !cases[key] {
							t.Error("missing case", key)
						}
					}
				}
			}
		})
	}
}

func TestTimedRejectsFailures(t *testing.T) {
	want := errors.New("write failed")
	_, err := timed(t.Context(), 8, 16, 0, func(context.Context, int) error { return want })
	if !errors.Is(err, want) {
		t.Fatalf("expected %v, got %v", want, err)
	}
}
