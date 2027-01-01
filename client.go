package tern

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/Xiaoxusheng/ternseal/internal/link"
	"github.com/Xiaoxusheng/ternseal/wire"
	"github.com/quic-go/quic-go"
)

// Client 复用 QUIC 连接并发发起请求。DialCluster 建立的客户端支持自动切换。
type Client struct {
	cluster *clusterClient
	conn    *quic.Conn
	scope   [32]byte
	addr    string
	cfg     *tls.Config
}

// 只有全部候选地址都在 QUIC 握手阶段超时，才允许重新建连。
// TLS 身份、应用拒绝和上下文截止等错误直接返回。
func handshakeTimedOut(err error) bool {
	switch e := err.(type) {
	case *quic.HandshakeTimeoutError, *quic.IdleTimeoutError:
		return true
	case interface{ Unwrap() []error }:
		causes := e.Unwrap()
		for _, cause := range causes {
			if !handshakeTimedOut(cause) {
				return false
			}
		}
		return len(causes) != 0
	case interface{ Unwrap() error }:
		return handshakeTimedOut(e.Unwrap())
	}
	return false
}

// Dial 要求 cfg.ServerName 是预配置的 DNS 名，addr 是实际 UDP 地址。
// 仅在尚未交付连接且握手超时时，沿用调用方的截止时间和本地绑定再拨一次。
func Dial(ctx context.Context, addr string, cfg *tls.Config) (*Client, error) {
	if cfg == nil {
		return nil, errors.New("tern: TLS config required")
	}
	tc, err := credentials(cfg, cfg.ServerName, false)
	if err != nil {
		return nil, err
	}
	conn, err := link.Dial(ctx, addr, tc, quicConfig(false))
	if ctx.Err() == nil && handshakeTimedOut(err) {
		conn, err = link.Dial(ctx, addr, tc, quicConfig(false))
	}
	if err != nil {
		return nil, fmt.Errorf("tern dial: %w", err)
	}
	state := conn.ConnectionState()
	if state.Used0RTT || len(state.TLS.VerifiedChains) == 0 || len(state.TLS.VerifiedChains[0]) == 0 {
		conn.CloseWithError(internalError, "")
		return nil, errors.New("tern: no verified handshake")
	}
	// 保守绑定本地主体、服务地址和签发根。跨地址或换身份不能自动重放。
	c := &Client{conn: conn, addr: addr, cfg: cfg.Clone()}
	c.scope = c.identityScope(addr)
	return c, nil
}

func (c *Client) identityScope(target string) [32]byte {
	chain := c.conn.ConnectionState().TLS.VerifiedChains[0]
	tc := c.cfg
	fp := sha256.New()
	for _, part := range [][]byte{[]byte(ALPN), []byte(target), []byte(tc.ServerName), tc.Certificates[0].Certificate[0], chain[len(chain)-1].Raw} {
		fp.Write(binary.BigEndian.AppendUint64(nil, uint64(len(part))))
		fp.Write(part)
	}
	return [32]byte(fp.Sum(nil))
}

func (c *Client) Close() error {
	if c.cluster != nil {
		return c.cluster.close()
	}
	return c.conn.CloseWithError(0, "")
}

// RoundTrip 不持久化。单地址传输只尝试一次，集群写入遇到失联会按原 Op 先查后重试。
// 需要持久化和离线停止决定的写操作建议通过 Journal 提交。
// 传输错误并不表示写入失败，调用期间调用方不得修改 req。
func (c *Client) RoundTrip(ctx context.Context, req wire.Message) (wire.Message, error) {
	if err := ctx.Err(); err != nil {
		return wire.Message{}, err
	}
	if c.cluster != nil {
		return c.cluster.roundTrip(ctx, req)
	}
	if !req.Code.IsRequest() {
		return wire.Message{}, errors.New("tern: not a request")
	}
	data, err := wire.Encode(req)
	if err != nil {
		return wire.Message{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, maxDuration)
	defer cancel()
	st, err := c.conn.OpenStreamSync(ctx)
	if err != nil {
		return wire.Message{}, fmt.Errorf("tern open stream: %w", err)
	}
	until, _ := ctx.Deadline()
	st.SetWriteDeadline(until)
	stop := context.AfterFunc(ctx, func() {
		st.CancelRead(cancelStream)
		st.CancelWrite(cancelStream)
	})
	defer stop()
	// 读写必须并行：服务端可以在收齐上传前停止接收并返回完整错误。
	sent := make(chan error, 1)
	go func() {
		_, e := st.Write(data)
		if e == nil {
			e = st.Close()
		}
		if e != nil {
			st.CancelWrite(cancelStream)
		}
		sent <- e
	}()
	// 本端在上传期间不一定有响应字节，读方向只应用本次调用的总预算。
	st.SetReadDeadline(until)
	res, readErr := wire.ReceiveResponse(st)
	if readErr != nil {
		st.CancelRead(cancelStream)
		st.CancelWrite(cancelStream)
	} else if res.Code.IsAttemptError() {
		st.CancelWrite(stopUpload)
	}
	writeErr := <-sent
	if readErr != nil {
		if ctx.Err() != nil {
			return wire.Message{}, ctx.Err()
		}
		return wire.Message{}, fmt.Errorf("tern response: %w", readErr)
	}
	if writeErr != nil && !res.Code.IsAttemptError() {
		return wire.Message{}, fmt.Errorf("tern send: %w", writeErr)
	}
	if err = wire.ValidateResponse(req, res); err != nil {
		return wire.Message{}, fmt.Errorf("invalid response: %w", err)
	}
	return res, nil
}

// Read 读取给定资源的当前版本。
func (c *Client) Read(ctx context.Context, target string) (wire.Message, error) {
	return c.RoundTrip(ctx, wire.Message{Code: wire.Read, Fields: map[byte][]byte{wire.Target: []byte(target)}})
}

// NewWrite 为新意图生成操作号。DELETE 的 format 必须为 0，match 为 nil 表示无条件。
func NewWrite(method wire.Code, target string, format byte, body, match []byte) (wire.Message, error) {
	if method != wire.Put && method != wire.Call && method != wire.Delete {
		return wire.Message{}, errors.New("tern: expected PUT, CALL or DELETE")
	}
	op := make([]byte, 24)
	binary.BigEndian.PutUint64(op, uint64(time.Now().UnixMilli()))
	if _, err := rand.Read(op[8:]); err != nil {
		return wire.Message{}, err
	}
	f := map[byte][]byte{wire.Target: []byte(target), wire.Op: op}
	if format != 0 {
		f[wire.Format] = []byte{format}
	}
	if match != nil {
		f[wire.Match] = match
	}
	req := wire.Message{Code: method, Fields: f, Body: body}
	if _, err := wire.Encode(req); err != nil {
		return wire.Message{}, err
	}
	return req, nil
}

// Reference 根据原始写入构造 CHECK 或 SEAL。原始字段内容须保持不变。
func Reference(req wire.Message, action wire.Code) (wire.Message, error) {
	if (action != wire.Check && action != wire.Seal) || req.Code < wire.Put || req.Code > wire.Call {
		return wire.Message{}, errors.New("tern: invalid receipt reference")
	}
	data, err := wire.Encode(req)
	if err != nil {
		return wire.Message{}, err
	}
	hash := sha256.Sum256(data)
	ref := binary.BigEndian.AppendUint16(nil, uint16(req.Code))
	return wire.Message{Code: action, Fields: map[byte][]byte{
		wire.Target: req.Fields[wire.Target], wire.Op: req.Fields[wire.Op], wire.Ref: append(ref, hash[:]...),
	}}, nil
}
