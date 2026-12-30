package wire

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"testing"
	"testing/iotest"
)

type vector struct {
	ID, Hex, Expect string
	FIN             bool
	Request         string `json:"request_id"`
	Original        string `json:"original_id"`
}

func loadVectors(t testing.TB) []vector {
	t.Helper()
	raw, err := os.ReadFile("../testdata/tern-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var suite struct {
		Cases []vector
		Spec  string
	}
	if err = json.Unmarshal(raw, &suite); err != nil {
		t.Fatal(err)
	}
	if len(suite.Cases) != 32 || suite.Spec != "tern/1-d01" {
		t.Fatal("wrong test suite")
	}
	return suite.Cases
}

func (v vector) bytes(t testing.TB) []byte {
	t.Helper()
	raw, err := hex.DecodeString(v.Hex)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestVectors(t *testing.T) {
	cases := loadVectors(t)
	data := make(map[string][]byte)
	for _, v := range cases {
		data[v.ID] = v.bytes(t)
	}
	if len(data) != len(cases) {
		t.Fatal("duplicate vector ID")
	}
	for _, v := range cases {
		t.Run(v.ID, func(t *testing.T) {
			buf := data[v.ID]
			if !v.FIN {
				timeout := errors.New("no FIN before deadline")
				_, err := Receive(io.MultiReader(bytes.NewReader(buf), iotest.ErrReader(timeout)))
				if !errors.Is(err, timeout) || ErrorCode(err) != 0 || v.Expect != "INCOMPLETE" {
					t.Fatalf("expected incomplete read, got %v", err)
				}
				return
			}
			m, err := Receive(iotest.OneByteReader(bytes.NewReader(buf)))
			direct, decodeErr := Decode(buf)
			if (err == nil) != (decodeErr == nil) || ErrorCode(err) != ErrorCode(decodeErr) {
				t.Fatalf("stream %v and buffer %v disagree", err, decodeErr)
			}
			if err == nil {
				for _, msg := range []Message{m, direct} {
					out, encodeErr := Encode(msg)
					if encodeErr != nil || !bytes.Equal(out, buf) {
						t.Fatalf("round trip failed: %v, %x", encodeErr, out)
					}
				}
				if v.Original != "" {
					raw := data[v.Original]
					digest := sha256.Sum256(raw)
					ref := m.Fields[Ref]
					if len(ref) != 34 || !bytes.Equal(ref[:2], raw[4:6]) || !bytes.Equal(ref[2:], digest[:]) {
						t.Fatal("Ref does not match original request")
					}
				}
				if v.Request != "" {
					req, e := Decode(data[v.Request])
					if e != nil {
						t.Fatal(e)
					}
					err = ValidateResponse(req, m)
				}
			}
			got := m.Code.String()
			if err != nil {
				got = ErrorCode(err).String()
				if v.Request != "" {
					got = "INVALID_RESPONSE"
				}
			}
			if got != v.Expect {
				t.Fatalf("got %s, want %s, err=%v", got, v.Expect, err)
			}
		})
	}
}

type readWithLastError struct {
	*bytes.Reader
	last error
}

func (r readWithLastError) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if r.Len() == 0 && n > 0 {
		return n, r.last
	}
	return n, err
}

func TestReceiveFinAndReset(t *testing.T) {
	reset := errors.New("stream reset")
	for _, m := range []Message{{Code: Busy}, {Code: Read, Fields: map[byte][]byte{Target: []byte("/a")}}} {
		buf, err := Encode(m)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < len(buf); i++ {
			if _, err := Receive(bytes.NewReader(buf[:i])); ErrorCode(err) != Malformed {
				t.Fatalf("%s truncated at %d: %v", m.Code, i, err)
			}
			r := io.MultiReader(bytes.NewReader(buf[:i]), bytes.NewReader(buf[i:]))
			if _, err := Receive(r); err != nil {
				t.Fatalf("split at %d: %v", i, err)
			}
		}
		if _, err := Receive(readWithLastError{bytes.NewReader(buf), io.EOF}); err != nil {
			t.Fatal(err)
		}
		if _, err := Receive(readWithLastError{bytes.NewReader(buf), reset}); err != reset {
			t.Fatalf("lost reset on last read: %v", err)
		}
		if _, err := Receive(io.MultiReader(bytes.NewReader(buf), iotest.ErrReader(io.ErrUnexpectedEOF))); err != io.ErrUnexpectedEOF {
			t.Fatalf("lost I/O error: %v", err)
		}
	}
}

func TestExactLimits(t *testing.T) {
	m := Message{Code: Result, Fields: map[byte][]byte{Format: {1}, 0xff: make([]byte, MaxMetadata-7)}, Body: make([]byte, MaxBody)}
	raw, err := Encode(m)
	if err != nil || len(raw) != HeaderSize+MaxMetadata+MaxBody {
		t.Fatalf("len=%d, err=%v", len(raw), err)
	}
	if _, err = Receive(bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	m.Body = append(m.Body, 1)
	if _, err = Encode(m); ErrorCode(err) != TooLarge {
		t.Errorf("oversized body: %v", err)
	}
	m.Body = nil
	m.Fields[255] = append(m.Fields[255], 1)
	if _, err = Encode(m); ErrorCode(err) != TooLarge {
		t.Errorf("oversized metadata: %v", err)
	}
	raw[HeaderSize-4] = 0xff
	if _, err = Receive(io.MultiReader(bytes.NewReader(raw[:HeaderSize]), iotest.ErrReader(io.ErrNoProgress))); ErrorCode(err) != TooLarge {
		t.Fatalf("did not reject immediately after header: %v", err)
	}
}

func TestRejectWrongDirectionBeforeLength(t *testing.T) {
	request := []byte{'T', 'N', 1, 0, 0, 1, 0, 4, 0, 0, 0, 0, 1, 0, 1, '/'}
	response := []byte{'T', 'N', 1, 1, 2, 0, 0, 0, 0, 0, 0, 0}
	if m, err := ReceiveRequest(bytes.NewReader(request)); err != nil || m.Code != Read {
		t.Fatalf("request: %v, %v", m.Code, err)
	}
	if m, err := ReceiveResponse(bytes.NewReader(response)); err != nil || m.Code != Missing {
		t.Fatalf("response: %v, %v", m.Code, err)
	}
	request[8], response[8] = 0xff, 0xff
	if _, err := ReceiveRequest(bytes.NewReader(response)); ErrorCode(err) != Malformed {
		t.Fatalf("expected direction error before length, got %v", err)
	}
	if _, err := ReceiveResponse(bytes.NewReader(request)); ErrorCode(err) != Malformed {
		t.Fatalf("expected direction error before length, got %v", err)
	}
}

func FuzzDecode(f *testing.F) {
	for _, v := range loadVectors(f) {
		f.Add(v.bytes(f))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		msg, err := Decode(raw)
		if err != nil {
			return
		}
		out, err := Encode(msg)
		if err != nil || !bytes.Equal(raw, out) {
			t.Fatalf("did not preserve exact bytes: %v", err)
		}
		if _, err := Receive(iotest.DataErrReader(bytes.NewReader(raw))); err != nil {
			t.Fatal(err)
		}
	})
}
