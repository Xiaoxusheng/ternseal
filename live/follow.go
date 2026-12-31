package live

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"

	"github.com/quic-go/quic-go"
)

// ServerFingerprint 返回本连接实际通过 TLS 验证的服务端叶证书指纹。
// 重连时可用它限制本地消费记录的适用范围。
func (c *Client) ServerFingerprint() [32]byte {
	return sha256.Sum256(c.conn.ConnectionState().TLS.PeerCertificates[0].Raw)
}

// Retryable 供订阅和观看端判断一次网络中断是否允许重连。
// 调用方须先检查自身上下文。此结果不能用于决定是否重发发布或其他写操作。
func Retryable(err error) bool {
	switch {
	case err == nil, errors.Is(err, context.Canceled), errors.Is(err, ErrDenied), errors.Is(err, ErrInvalid), errors.Is(err, ErrGap):
		return false
	case errors.Is(err, ErrCapacity), errors.Is(err, ErrInterrupted), errors.Is(err, ErrSlow), errors.Is(err, ErrUnavailable):
		return true
	}
	// QUIC 的 TLS 拒绝也会包装 net.ErrClosed。必须先识别协议和握手错误。
	if e, ok := errors.AsType[*quic.TransportError](err); ok {
		switch e.ErrorCode {
		case quic.NoError, quic.ConnectionRefused, quic.NoViablePathError:
			return true
		}
		return false
	}
	if e, ok := errors.AsType[*quic.ApplicationError](err); ok {
		return e.ErrorCode == 0 || e.ErrorCode == 0x21
	}
	if e, ok := errors.AsType[*quic.StreamError](err); ok {
		return e.Remote && (e.ErrorCode == 0x20 || e.ErrorCode == 0x21)
	}
	if _, ok := errors.AsType[*quic.VersionNegotiationError](err); ok {
		return false
	}
	if e, ok := errors.AsType[*net.DNSError](err); ok {
		return e.IsTimeout || e.IsTemporary
	}
	if _, ok := errors.AsType[*net.OpError](err); ok {
		return true
	}
	if e, ok := errors.AsType[net.Error](err); ok && e.Timeout() {
		return true
	}
	return errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrUnexpectedEOF)
}
