// Package live 实现 TernSeal 实时消息与媒体流。该试验协议使用独立 ALPN，
// 与普通的 Tern/1 请求、回执和文件模式分开运行。
package live

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	ALPN       = "tern-live/1-d01"
	MaxMessage = 64 << 10
	MaxMedia   = 32 << 10
	maxTopic   = 96
	maxFrame   = 1 + maxTopic + MaxMessage
	heartbeat  = 5 * time.Second
	readWait   = 30 * time.Second
	writeWait  = 10 * time.Second
)

var (
	ErrGap         = errors.New("live: history gap or cursor from another topic/service")
	ErrCapacity    = errors.New("live: capacity reached")
	ErrInvalid     = errors.New("live: invalid request or frame")
	ErrClosed      = errors.New("live: closed")
	ErrDenied      = errors.New("live: denied")
	ErrBusy        = errors.New("live: channel already in use")
	ErrSlow        = errors.New("live: slow consumer")
	ErrInterrupted = errors.New("live: interrupted")
	ErrUnavailable = errors.New("live: unavailable")
)

// Cursor 只在产生它的服务与主题内有效。零值表示从最早保留的事件开始。
type Cursor struct {
	Epoch [16]byte
	Seq   uint64
}

// Event.Data 为本条事件独有的载荷，游标表示处理完该事件的位置。
type Event struct {
	Cursor Cursor
	Data   []byte
}

func (c Cursor) encode() []byte {
	b := make([]byte, 24)
	copy(b, c.Epoch[:])
	binary.BigEndian.PutUint64(b[16:], c.Seq)
	return b
}

func (c Cursor) String() string { return hex.EncodeToString(c.encode()) }

// ParseCursor 解码完整游标。拒绝将无效文本解释为从头消费。
func ParseCursor(s string) (Cursor, error) {
	if len(s) != 48 {
		return Cursor{}, ErrInvalid
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return Cursor{}, ErrInvalid
	}
	return decodeCursor(b)
}

func decodeCursor(b []byte) (Cursor, error) {
	if len(b) != 24 || [16]byte(b) == [16]byte{} {
		return Cursor{}, ErrInvalid
	}
	return Cursor{Epoch: [16]byte(b), Seq: binary.BigEndian.Uint64(b[16:])}, nil
}

func validTopic(s string) bool {
	if len(s) == 0 || len(s) > maxTopic || s == "." || s == ".." {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' {
			continue
		}
		return false
	}
	return true
}

const (
	publish byte = 1 + iota
	subscribe
	tail
	stream
	watch
	ready   byte = 0x10
	event   byte = 0x11
	ack     byte = 0x12
	data    byte = 0x13
	end     byte = 0x14
	ping    byte = 0x15
	failure byte = 0x7f
)

var reasons = []error{ErrUnavailable, ErrInvalid, ErrDenied, ErrGap, ErrCapacity, ErrBusy, ErrSlow, ErrInterrupted, ErrClosed}

func reason(err error) byte {
	for i, e := range reasons {
		if errors.Is(err, e) {
			return byte(i)
		}
	}
	return 0
}

func opener(topic string, extra []byte) []byte {
	b := make([]byte, 1, len(topic)+1+len(extra))
	b[0] = byte(len(topic))
	b = append(b, topic...)
	return append(b, extra...)
}

func parseOpen(kind byte, b []byte) (string, []byte, error) {
	if len(b) == 0 || len(b) < 1+int(b[0]) {
		return "", nil, ErrInvalid
	}
	n := 1 + int(b[0])
	name, extra := string(b[1:n]), b[n:]
	if !validTopic(name) {
		return "", nil, ErrInvalid
	}
	switch kind {
	case publish:
		if len(extra) == 0 || len(extra) > MaxMessage {
			return "", nil, ErrInvalid
		}
	case subscribe:
		if len(extra) != 0 && len(extra) != 24 {
			return "", nil, ErrInvalid
		}
	case tail, watch, stream:
		if len(extra) != 0 {
			return "", nil, ErrInvalid
		}
	default:
		return "", nil, ErrInvalid
	}
	return name, extra, nil
}

// 长度先于分配校验。一次只允许一个读者和一个写者。
func frame(r io.Reader) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	if n > maxFrame {
		return 0, nil, ErrInvalid
	}
	switch h[0] {
	case publish:
		if n < 3 {
			return 0, nil, ErrInvalid
		}
	case subscribe:
		if n < 2 || n > 1+maxTopic+24 {
			return 0, nil, ErrInvalid
		}
	case tail, stream, watch:
		if n < 2 || n > 1+maxTopic {
			return 0, nil, ErrInvalid
		}
	case ready:
		if n != 0 && n != 24 {
			return 0, nil, ErrInvalid
		}
	case event:
		if n <= 24 || n > MaxMessage+24 {
			return 0, nil, ErrInvalid
		}
	case ack:
		if n != 24 {
			return 0, nil, ErrInvalid
		}
	case data:
		if n == 0 || n > MaxMedia {
			return 0, nil, ErrInvalid
		}
	case ping, end:
		if n != 0 {
			return 0, nil, ErrInvalid
		}
	case failure:
		if n != 1 {
			return 0, nil, ErrInvalid
		}
	default:
		return 0, nil, ErrInvalid
	}
	b := make([]byte, int(n))
	if _, err := io.ReadFull(r, b); err != nil {
		return 0, nil, err
	}
	return h[0], b, nil
}

func read(st *quic.Stream) (byte, []byte, error) {
	if err := st.SetReadDeadline(time.Now().Add(readWait)); err != nil {
		return 0, nil, err
	}
	k, b, err := frame(st)
	if errors.Is(err, io.EOF) {
		err = ErrInterrupted
	}
	return k, b, err
}

func send(st *quic.Stream, k byte, b []byte) error {
	if len(b) > maxFrame {
		return ErrInvalid
	}
	if err := st.SetWriteDeadline(time.Now().Add(writeWait)); err != nil {
		return err
	}
	raw := make([]byte, 5+len(b))
	raw[0] = k
	binary.BigEndian.PutUint32(raw[1:5], uint32(len(b)))
	copy(raw[5:], b)
	n, err := st.Write(raw)
	if err == nil && n != len(raw) {
		return io.ErrShortWrite
	}
	return err
}

func expectFIN(st *quic.Stream) error {
	if err := st.SetReadDeadline(time.Now().Add(writeWait)); err != nil {
		return err
	}
	var p [1]byte
	n, err := st.Read(p[:])
	if n == 0 && err == io.EOF {
		return nil
	}
	return ErrInvalid
}
