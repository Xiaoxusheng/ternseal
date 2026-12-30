package wire

import (
	"encoding/binary"
	"io"
	"maps"
	"slices"
)

const (
	HeaderSize  = 12
	MaxMetadata = 4096
	MaxBody     = 1 << 20
)

// Encode 严格按标签升序编码，不改写正文或剔除未知可忽略字段。
func Encode(m Message) ([]byte, error) {
	n := 0
	for _, v := range m.Fields {
		if len(v) > MaxMetadata-n-3 {
			return nil, &protocolError{TooLarge, "metadata limit"}
		}
		n += 3 + len(v)
	}
	if len(m.Body) > MaxBody {
		return nil, &protocolError{TooLarge, "body limit"}
	}
	if err := validate(m); err != nil {
		return nil, err
	}
	buf := make([]byte, HeaderSize, HeaderSize+n+len(m.Body))
	buf[0], buf[1], buf[2] = 'T', 'N', 1
	if !m.Code.IsRequest() {
		buf[3] = 1
	}
	binary.BigEndian.PutUint16(buf[4:], uint16(m.Code))
	binary.BigEndian.PutUint16(buf[6:], uint16(n))
	binary.BigEndian.PutUint32(buf[8:], uint32(len(m.Body)))
	for _, tag := range slices.Sorted(maps.Keys(m.Fields)) {
		value := m.Fields[tag]
		buf = append(buf, tag)
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(value)))
		buf = append(buf, value...)
	}
	return append(buf, m.Body...), nil
}

type header struct {
	code       Code
	meta, body int
}

func parseHeader(buf []byte) (header, error) {
	if len(buf) < HeaderSize || buf[0] != 'T' || buf[1] != 'N' || buf[2] != 1 || buf[3] > 1 {
		return header{}, malformed("invalid header")
	}
	code := Code(binary.BigEndian.Uint16(buf[4:]))
	if _, known := names[code]; known && (buf[3] == 0) != code.IsRequest() {
		return header{}, malformed("wrong message direction")
	}
	m, b := binary.BigEndian.Uint16(buf[6:]), binary.BigEndian.Uint32(buf[8:])
	if m > MaxMetadata || b > MaxBody {
		return header{}, &protocolError{TooLarge, "declared length exceeds limit"}
	}
	return header{code, int(m), int(b)}, nil
}

// Decode 解码已由调用方确认完整且正常结束的消息。返回的切片引用 raw。
func Decode(raw []byte) (Message, error) {
	h, err := parseHeader(raw)
	if err != nil {
		return Message{}, err
	}
	return h.decode(raw[HeaderSize:])
}

func (h header) decode(data []byte) (Message, error) {
	if uint64(len(data)) != uint64(h.meta)+uint64(h.body) {
		return Message{}, malformed("length mismatch")
	}
	fields := make(map[byte][]byte)
	meta := data[:h.meta]
	var prev byte
	for len(meta) > 0 {
		if len(meta) < 3 || meta[0] <= prev {
			return Message{}, malformed("invalid tag or ordering")
		}
		prev = meta[0]
		size := int(binary.BigEndian.Uint16(meta[1:]))
		meta = meta[3:]
		if size > len(meta) {
			return Message{}, malformed("field exceeds metadata")
		}
		fields[prev] = meta[:size:size]
		meta = meta[size:]
	}
	m := Message{Code: h.code, Fields: fields, Body: data[h.meta:len(data):len(data)]}
	if err := validate(m); err != nil {
		return Message{}, err
	}
	return m, nil
}

// Receive 读取任一方向的消息，只有正常 EOF 才代表 FIN。
// 流超时由调用方设置，已知角色时优先使用 ReceiveRequest 或 ReceiveResponse。
func Receive(r io.Reader) (Message, error) {
	return receive(r, -1)
}

// ReceiveRequest 只接收请求，发现方向错误时立即拒绝。
func ReceiveRequest(r io.Reader) (Message, error) {
	return receive(r, 0)
}

// ReceiveResponse 只接收响应，调用方还须用 ValidateResponse 检查配对。
func ReceiveResponse(r io.Reader) (Message, error) {
	return receive(r, 1)
}

func receive(r io.Reader, direction int) (Message, error) {
	var prefix [HeaderSize]byte
	fin, err := readPart(r, prefix[:])
	if err != nil {
		return Message{}, err
	}
	if direction >= 0 && int(prefix[3]) != direction {
		return Message{}, malformed("unexpected direction for stream role")
	}
	h, err := parseHeader(prefix[:])
	if err != nil {
		return Message{}, err
	}
	if fin {
		return h.decode(nil)
	}
	size := uint64(h.meta) + uint64(h.body)
	payload := make([]byte, int(size))
	fin, err = readPart(r, payload)
	if err != nil {
		return Message{}, err
	}
	if !fin {
		var extra [1]byte
		for tries := 0; ; tries++ {
			n, err := r.Read(extra[:])
			if err != nil && err != io.EOF {
				return Message{}, err
			}
			if n != 0 {
				return Message{}, malformed("trailing data")
			}
			if err == io.EOF {
				break
			}
			if tries >= 99 {
				return Message{}, io.ErrNoProgress
			}
		}
	}
	return h.decode(payload)
}

// io.ReadFull 在恰好填满缓冲区时会吞掉同次读取返回的复位错误。
func readPart(r io.Reader, dst []byte) (fin bool, err error) {
	for idle := 0; len(dst) > 0; {
		n, err := r.Read(dst)
		dst = dst[n:]
		if err == io.EOF {
			if len(dst) > 0 {
				return true, malformed("truncated message")
			}
			return true, nil
		}
		if err != nil {
			return false, err
		}
		if n == 0 {
			idle++
			if idle >= 100 {
				return false, io.ErrNoProgress
			}
		} else {
			idle = 0
		}
	}
	return false, nil
}
