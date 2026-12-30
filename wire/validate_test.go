package wire

import (
	"strings"
	"testing"
)

func TestIJSON(t *testing.T) {
	nest := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	good := []string{`{"name":"a","other":{"name":true}}`, `"\ud83d\ude80"`, `"\\ud800"`,
		`[null,-9007199254740991,9007199254740991,0]`, " \r\n true\t", `"中文"`, nest(64)}
	bad := []string{"", " ", `null false`, "0x3", "1e3", "1.0", "-0", "01", "+1", "-9007199254740992", "9007199254740992",
		`{"a":0,"\u0061":1}`, `{"x":{"y":0,"y":2}}`, `"\ud800"`, `"\udc00"`, `"\ud800a"`,
		`"\ufdd0"`, `{"\uffff":0}`, `"\udbff\udffe"`, "\"\x80\"", "\ufeff{}", "true[", "true]", nest(65)}
	test := func(s string, ok bool) {
		t.Helper()
		m := Message{Code: Result, Fields: map[byte][]byte{Format: {3}}, Body: []byte(s)}
		_, err := Encode(m)
		if (err == nil) != ok || (!ok && ErrorCode(err) != Malformed) {
			t.Errorf("JSON %q valid=%v, err=%v", s, ok, err)
		}
	}
	for _, s := range good {
		test(s, true)
	}
	for _, s := range bad {
		test(s, false)
	}
}

func TestTarget(t *testing.T) {
	path := strings.Repeat("/"+strings.Repeat("x", 63), 16)
	for _, s := range []string{"/", "/x", "/a/0-A.Z_", "/...", path} {
		if _, err := Encode(Message{Code: Read, Fields: map[byte][]byte{Target: []byte(s)}}); err != nil {
			t.Errorf("valid path %q: %v", s, err)
		}
	}
	for _, s := range []string{"", "a", "/a/", "//x", "/a//b", "/.", "/../b", "/x?y=1", "/x%2fy", "/a\\b", "/中文", "/" + strings.Repeat("y", 64), path + "/a"} {
		if _, err := Encode(Message{Code: Read, Fields: map[byte][]byte{Target: []byte(s)}}); ErrorCode(err) != Malformed {
			t.Errorf("bad path %q: %v", s, err)
		}
	}
}

func TestFields(t *testing.T) {
	for i, m := range []Message{
		{Code: Read, Fields: map[byte][]byte{0: nil, Target: []byte("/")}},
		{Code: Delete, Fields: map[byte][]byte{Target: []byte("/"), Op: make([]byte, 23)}},
		{Code: Read, Fields: map[byte][]byte{Target: []byte("/"), Version: make([]byte, 16)}},
		{Code: Put, Fields: map[byte][]byte{Target: []byte("/"), Op: make([]byte, 24)}},
		{Code: Check, Fields: map[byte][]byte{Target: []byte("/"), Op: make([]byte, 24), Ref: make([]byte, 34)}},
		{Code: Seal, Fields: map[byte][]byte{Target: []byte("/"), Op: make([]byte, 24), Ref: make([]byte, 1)}},
		{Code: Stored, Fields: map[byte][]byte{Version: make([]byte, 15)}},
		{Code: Result, Fields: map[byte][]byte{Format: {2, 3}}},
		{Code: Result, Fields: map[byte][]byte{Format: {2}}, Body: []byte("\ufefftext")},
		{Code: Busy, Body: []byte("bad")},
	} {
		if _, err := Encode(m); ErrorCode(err) != Malformed {
			t.Errorf("case %d: %v", i, err)
		}
	}
	for _, m := range []Message{{Code: 7}, {Code: Busy, Fields: map[byte][]byte{7: nil}}, {Code: Result, Fields: map[byte][]byte{Format: {4}}}} {
		if _, err := Encode(m); ErrorCode(err) != Unsupported {
			t.Errorf("got %v", err)
		}
	}
	for _, code := range []Code{Read, Busy} {
		m := Message{Code: code}
		if code == Read {
			m.Fields = map[byte][]byte{Target: []byte("/")}
		}
		b, err := Encode(m)
		if err != nil {
			t.Fatal(err)
		}
		b[3] ^= 1
		if _, err = Decode(b); ErrorCode(err) != Malformed {
			t.Errorf("incorrect direction accepted for %v", code)
		}
	}
}

func TestPairing(t *testing.T) {
	ops := map[Code][]Code{
		Read:   {Value, Missing},
		Put:    {Stored, Rejected, Sealed},
		Delete: {Removed, Missing, Rejected, Sealed},
		Call:   {Result, Rejected, Sealed},
		Check:  {Stored, Stale, Rejected, Sealed, Unseen},
		Seal:   {Stored, Stale, Rejected, Sealed},
	}
	for method, accepted := range ops {
		req := Message{Code: method}
		if method == Check || method == Seal {
			ref := make([]byte, 34)
			ref[1] = byte(Put)
			req.Fields = map[byte][]byte{Ref: ref}
		}
		for code := range names {
			want := code.IsAttemptError() && !(method == Read && (code == Conflict || code == Early || code == Expired))
			for _, c := range accepted {
				if c == code {
					want = true
				}
			}
			if err := ValidateResponse(req, Message{Code: code}); (err == nil) != want {
				t.Errorf("%s / %s: %v, want valid=%v", method, code, err, want)
			}
		}
	}
	for _, method := range []Code{Put, Delete} {
		req := Message{Code: method, Fields: map[byte][]byte{Match: make([]byte, 16)}}
		if err := ValidateResponse(req, Message{Code: Stale}); err != nil {
			t.Error(err)
		}
		if err := ValidateResponse(req, Message{Code: Missing}); err == nil {
			t.Error("conditional write accepted MISSING")
		}
	}
}
