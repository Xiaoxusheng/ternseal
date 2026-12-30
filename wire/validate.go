package wire

import (
	"bytes"
	"encoding/binary"
	"encoding/json/jsontext"
	"io"
	"strconv"
	"unicode/utf8"
)

// 位集合只描述 1–6 号核心字段，未知扩展依据其最高位单独处理。
const (
	address    = 1 << Target
	operation  = address | 1<<Op
	versioned  = 1 << Version
	typed      = 1 << Format
	referenced = operation | 1<<Ref
)

var required = map[Code]byte{
	Read: address, Put: operation | typed, Delete: operation,
	Call: operation | typed, Check: referenced, Seal: referenced,
	Value: typed | versioned, Stored: versioned, Result: typed,
}

func validate(m Message) error {
	if _, ok := m.Fields[0]; ok {
		return malformed("zero tag")
	}
	if _, ok := names[m.Code]; !ok {
		return &protocolError{Unsupported, "unknown message code"}
	}
	var mask byte
	for tag := range m.Fields {
		if tag >= 0x80 {
			continue
		}
		if tag > Ref {
			return &protocolError{Unsupported, "unknown mandatory field"}
		}
		mask |= 1 << tag
	}
	if f := m.Fields[Format]; len(f) == 1 && (f[0] < 1 || f[0] > 3) {
		return &protocolError{Unsupported, "unknown format"}
	}
	want := required[m.Code]
	if (m.Code == Put || m.Code == Delete) && mask&(1<<Match) != 0 {
		want |= 1 << Match
	}
	if mask != want {
		return malformed("invalid field combination")
	}
	for tag, value := range m.Fields {
		switch tag {
		case Target:
			if !validPath(value) {
				return malformed("invalid path")
			}
		case Op:
			if len(value) != 24 {
				return malformed("invalid operation ID")
			}
		case Match, Version:
			if len(value) != 16 || (m.Code != Put && [16]byte(value) == [16]byte{}) {
				return malformed("invalid version")
			}
		case Ref:
			if len(value) != 34 {
				return malformed("invalid reference")
			}
			method := Code(binary.BigEndian.Uint16(value))
			if method < Put || method > Call {
				return malformed("invalid referenced method")
			}
		case Format:
			if len(value) != 1 {
				return malformed("invalid format length")
			}
		}
	}
	if want&typed == 0 {
		if len(m.Body) > 0 {
			return malformed("unexpected body")
		}
		return nil
	}
	switch m.Fields[Format][0] {
	case 2:
		if !utf8.Valid(m.Body) || bytes.HasPrefix(m.Body, []byte("\ufeff")) {
			return malformed("invalid UTF-8 text")
		}
	case 3:
		if !validJSON(m.Body) {
			return malformed("invalid I-JSON body")
		}
	}
	return nil
}

func validPath(path []byte) bool {
	if len(path) == 0 || len(path) > 1024 || path[0] != '/' {
		return false
	}
	if len(path) == 1 {
		return true
	}
	for s := range bytes.SplitSeq(path[1:], []byte{'/'}) {
		if len(s) < 1 || len(s) > 63 || string(s) == "." || string(s) == ".." {
			return false
		}
		for _, c := range s {
			if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' {
				continue
			}
			return false
		}
	}
	return true
}

// jsontext 默认校验 UTF-8、代理对和还原后的重复对象名。只读 token，不做重编码。
func validJSON(b []byte) bool {
	const maxInt = 1<<53 - 1
	d := jsontext.NewDecoder(bytes.NewReader(b))
	for {
		token, err := d.ReadToken()
		if err != nil || d.StackDepth() > 64 {
			return false
		}
		switch token.Kind() {
		case '0':
			s := token.String()
			n, err := strconv.ParseInt(s, 10, 64)
			if err != nil || s == "-0" || n < -maxInt || n > maxInt {
				return false
			}
		case '"':
			for _, r := range token.String() {
				if r >= 0xfdd0 && r <= 0xfdef || r&0xffff >= 0xfffe {
					return false
				}
			}
		}
		if d.StackDepth() == 0 {
			_, err = d.ReadToken()
			return err == io.EOF
		}
	}
}
