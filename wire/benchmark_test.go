package wire

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// BenchmarkCodec 只计内存中的编解码。READ 无正文，读取载荷用对应的 VALUE 响应测量。
func BenchmarkCodec(b *testing.B) {
	target := []byte("/items/42")
	op := binary.BigEndian.AppendUint64(nil, 1700000000000)
	op = append(op, []byte("0123456789abcdef")...)
	version := []byte("0123456789abcdef")

	bench := func(name string, msg Message) {
		raw, err := Encode(msg)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("Encode/"+name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(raw)))
			for b.Loop() {
				if _, err := Encode(msg); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("Decode/"+name, func(b *testing.B) {
			b.ReportAllocs()
			// Decode 只引用二进制正文，不扫描所有载荷字节，不按报文字节数折算带宽。
			for b.Loop() {
				if _, err := Decode(raw); err != nil {
					b.Fatal(err)
				}
			}
		})
	}

	bench("READ", Message{Code: Read, Fields: map[byte][]byte{Target: target}})
	for _, size := range []struct {
		name string
		n    int
	}{{"1KiB", 1 << 10}, {"1MiB", 1 << 20}} {
		body := bytes.Repeat([]byte{0, 255, 1, 2}, size.n/4)
		bench("VALUE/"+size.name, Message{
			Code: Value, Fields: map[byte][]byte{Format: {1}, Version: version}, Body: body,
		})
		bench("PUT/"+size.name, Message{
			Code: Put, Fields: map[byte][]byte{Target: target, Op: op, Format: {1}}, Body: body,
		})
	}
	bench("CALL/JSON", Message{
		Code: Call, Fields: map[byte][]byte{Target: []byte("/jobs"), Op: op, Format: {3}},
		Body: []byte(`{"kind":"export","items":[1,2,3],"compress":true}`),
	})
}
