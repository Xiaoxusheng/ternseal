package live

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"

	"github.com/quic-go/quic-go"
)

func TestFollowRetryPolicy(t *testing.T) {
	for _, err := range []error{
		context.DeadlineExceeded, net.ErrClosed, ErrInterrupted, ErrCapacity, ErrSlow, ErrUnavailable,
		&quic.HandshakeTimeoutError{}, &quic.IdleTimeoutError{}, &quic.StatelessResetError{},
		&quic.TransportError{ErrorCode: quic.NoViablePathError},
		&quic.ApplicationError{Remote: true, ErrorCode: 0x21},
		&quic.StreamError{Remote: true, ErrorCode: 0x21},
		&net.DNSError{IsTemporary: true}, &net.OpError{Op: "read", Err: net.ErrClosed},
	} {
		if !Retryable(fmt.Errorf("wrapped: %w", err)) {
			t.Errorf("expected retry for %T: %v", err, err)
		}
	}
	for _, err := range []error{
		nil, context.Canceled, io.EOF, ErrDenied, ErrInvalid, ErrGap, ErrPending,
		&quic.TransportError{ErrorCode: 0x12a, Remote: true},
		&quic.ApplicationError{Remote: true, ErrorCode: 0x22},
		&quic.StreamError{Remote: true, ErrorCode: 0x22},
		&quic.VersionNegotiationError{},
		&net.DNSError{IsNotFound: true},
		errors.New("permanent"), errors.Join(ErrDenied, net.ErrClosed), errors.Join(ErrGap, ErrInterrupted),
	} {
		if Retryable(err) {
			t.Errorf("unexpected retry for %T: %v", err, err)
		}
	}
}
