// Package wire 实现 Tern/1 草案 01 信封、正文验证与请求响应配对。
package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Code 是请求方法码或响应结果码。
type Code uint16

const (
	Read Code = 0x0001 + iota
	Put
	Delete
	Call
	Check
	Seal
)

const (
	Value Code = 0x0100 + iota
	Stored
	Removed
	Result
	Sealed
	Unseen
)

const (
	Missing Code = 0x0200 + iota
	Stale
	Rejected
)

const (
	Malformed Code = 0x0300 + iota
	Unsupported
	TooLarge
	Denied
	Conflict
	Busy
	Unavailable
	Early
	Expired
)

var names = map[Code]string{
	Read: "READ", Put: "PUT", Delete: "DELETE", Call: "CALL", Check: "CHECK", Seal: "SEAL",
	Value: "VALUE", Stored: "STORED", Removed: "REMOVED", Result: "RESULT", Sealed: "SEALED", Unseen: "UNSEEN",
	Missing: "MISSING", Stale: "STALE", Rejected: "REJECTED",
	Malformed: "MALFORMED", Unsupported: "UNSUPPORTED", TooLarge: "TOO_LARGE", Denied: "DENIED",
	Conflict: "CONFLICT", Busy: "BUSY", Unavailable: "UNAVAILABLE", Early: "EARLY", Expired: "EXPIRED",
}

func (c Code) String() string {
	if name, ok := names[c]; ok {
		return name
	}
	return fmt.Sprintf("0x%04x", uint16(c))
}

func (c Code) IsRequest() bool      { return c >= Read && c <= Seal }
func (c Code) IsAttemptError() bool { return c >= Malformed && c <= Expired }

// 元数据标签。可忽略的未知字段仍须原样保留，用于请求摘要。
const (
	Target byte = 1 + iota
	Op
	Match
	Format
	Version
	Ref
)

// Message 表示一个方向的整条消息。Fields 使用原始字节存储字段值。
type Message struct {
	Code   Code
	Fields map[byte][]byte
	Body   []byte
}

type protocolError struct {
	code   Code
	reason string
}

func (e *protocolError) Error() string { return "tern: " + e.code.String() + ": " + e.reason }

func malformed(reason string) error { return &protocolError{Malformed, reason} }

// ErrorCode 返回协议错误的响应码。网络错误、未知错误、nil 返回 0。
func ErrorCode(err error) Code {
	var e *protocolError
	if errors.As(err, &e) {
		return e.code
	}
	return 0
}

// ValidateResponse 校验已解码的请求与响应的配对关系。
// CHECK / SEAL 只携带原方法，调用方需再按本地保存的原请求核对 Match 条件。
func ValidateResponse(req, resp Message) error {
	method, code := req.Code, resp.Code
	if !method.IsRequest() {
		return malformed("expected a request")
	}
	if code.IsAttemptError() {
		if method == Read && (code == Conflict || code == Early || code == Expired) {
			return malformed("operation error for READ")
		}
		return nil
	}
	recovered := method == Check || method == Seal
	if recovered {
		ref := req.Fields[Ref]
		if len(ref) != 34 {
			return malformed("invalid reference")
		}
		method = Code(binary.BigEndian.Uint16(ref))
		if method < Put || method > Call {
			return malformed("invalid original method")
		}
		if req.Code == Check && code == Unseen {
			return nil
		}
	}
	if method != Read && (code == Rejected || code == Sealed) {
		return nil
	}
	_, conditional := req.Fields[Match]
	switch method {
	case Read:
		if code == Value || code == Missing {
			return nil
		}
	case Put:
		if code == Stored || (code == Stale && (conditional || recovered)) {
			return nil
		}
	case Delete:
		if code == Removed || (code == Missing && (!conditional || recovered)) || (code == Stale && (conditional || recovered)) {
			return nil
		}
	case Call:
		if code == Result {
			return nil
		}
	}
	return malformed("unexpected response for method")
}
