package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	tern "github.com/Xiaoxusheng/ternseal"
	"github.com/Xiaoxusheng/ternseal/internal/localpki"
	"github.com/Xiaoxusheng/ternseal/wire"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type exchange func(context.Context, wire.Message) (wire.Message, error)

type session struct {
	call  exchange
	close func() error
}

const bind = "127.0.0.1:0"

func connect(ctx context.Context, protocol string, s, c *tls.Config, handler tern.Handler) (session, error) {
	switch protocol {
	case "tern":
		srv, err := tern.Listen(bind, localpki.Host, s, handler)
		if err != nil {
			return session{}, err
		}
		serveCtx, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- srv.Serve(serveCtx) }()
		conn, err := tern.Dial(ctx, srv.Addr().String(), c)
		if err != nil {
			stop()
			return session{}, errors.Join(err, <-done)
		}
		return session{conn.RoundTrip, func() error {
			err := conn.Close()
			stop()
			return errors.Join(err, <-done)
		}}, nil
	case "http2", "grpc":
		ln, err := net.Listen("tcp4", bind)
		if err != nil {
			return session{}, err
		}
		if protocol == "grpc" {
			return grpcSession(ln, s, c, handler)
		}
		return httpSession(ln, s, c, handler), nil
	default:
		return session{}, fmt.Errorf("unknown protocol %q", protocol)
	}
}

// 两个 TCP 通道复用相同的 Tern 请求验证与编码路径，以便只比较传输开销。
func handle(ctx context.Context, state tls.ConnectionState, src io.Reader, h tern.Handler) ([]byte, error) {
	if state.NegotiatedProtocol != "h2" || state.Version != tls.VersionTLS13 ||
		len(state.VerifiedChains) == 0 || state.ServerName != localpki.Host {
		return nil, errors.New("unexpected TLS state")
	}
	req, err := wire.ReceiveRequest(src)
	if err != nil {
		return nil, err
	}
	res := h(ctx, state.PeerCertificates[0], req)
	if err := wire.ValidateResponse(req, res); err != nil {
		return nil, err
	}
	return wire.Encode(res)
}

func receive(req wire.Message, src io.Reader) (wire.Message, error) {
	res, err := wire.ReceiveResponse(src)
	if err != nil {
		return wire.Message{}, err
	}
	return res, wire.ValidateResponse(req, res)
}

func httpSession(ln net.Listener, s, c *tls.Config, h tern.Handler) session {
	stop := httpServer(ln, s, h)
	client := httpClient(ln.Addr().String(), c, nil)
	return session{client.call, func() error { return errors.Join(client.close(), stop()) }}
}

func httpOnly() *http.Protocols {
	// 仅允许 TLS 上的 HTTP/2，禁止退回 HTTP/1.1 或经环境代理转发。
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	return protocols
}

func httpServer(ln net.Listener, s *tls.Config, h tern.Handler) func() error {
	srv := &http.Server{
		Protocols: httpOnly(), TLSConfig: s, ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ProtoMajor != 2 || r.TLS == nil || r.Method != http.MethodPost || r.URL.Path != "/exchange" {
				http.Error(w, "unexpected request", http.StatusBadRequest)
				return
			}
			out, err := handle(r.Context(), *r.TLS, r.Body, h)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(out)
		}),
	}
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(ln, "", "") }()
	return func() error {
		err := srv.Close()
		if e := <-done; !errors.Is(e, http.ErrServerClosed) {
			return errors.Join(err, e)
		}
		return err
	}
}

func httpClient(addr string, c *tls.Config, dial func(context.Context, string, string) (net.Conn, error)) session {
	tr := &http.Transport{DialContext: dial, Protocols: httpOnly(), TLSClientConfig: c, MaxConnsPerHost: 1, DisableCompression: true}
	url := "https://" + addr + "/exchange"
	call := func(ctx context.Context, req wire.Message) (wire.Message, error) {
		raw, err := wire.Encode(req)
		if err != nil {
			return wire.Message{}, err
		}
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
		if err != nil {
			return wire.Message{}, err
		}
		r.Header.Set("Content-Type", "application/octet-stream")
		resp, err := tr.RoundTrip(r)
		if err != nil {
			return wire.Message{}, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
			return wire.Message{}, fmt.Errorf("unexpected HTTP response: %s %s", resp.Proto, resp.Status)
		}
		return receive(req, resp.Body)
	}
	return session{call, func() error { tr.CloseIdleConnections(); return nil }}
}

const method = "/bench.Transport/Exchange"

func grpcSession(ln net.Listener, s, c *tls.Config, h tern.Handler) (session, error) {
	client, err := grpcClient(ln.Addr().String(), c)
	if err != nil {
		ln.Close()
		return session{}, err
	}
	stop := grpcServer(ln, s, h)
	return session{client.call, func() error { return errors.Join(client.close(), stop()) }}, nil
}

func grpcServer(ln net.Listener, s *tls.Config, h tern.Handler) func() error {
	// 使用标准 protobuf BytesValue 包装同一个二进制信封，包含真实的一元 RPC 开销。
	serve := func(_ any, ctx context.Context, decode func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
		input := new(wrapperspb.BytesValue)
		if err := decode(input); err != nil {
			return nil, err
		}
		p, ok := peer.FromContext(ctx)
		if !ok {
			return nil, errors.New("missing gRPC peer")
		}
		info, ok := p.AuthInfo.(credentials.TLSInfo)
		if !ok {
			return nil, errors.New("missing gRPC TLS")
		}
		out, err := handle(ctx, info.State, bytes.NewReader(input.Value), h)
		if err != nil {
			return nil, err
		}
		return wrapperspb.Bytes(out), nil
	}
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(s)))
	srv.RegisterService(&grpc.ServiceDesc{
		ServiceName: "bench.Transport",
		Methods:     []grpc.MethodDesc{{MethodName: "Exchange", Handler: serve}},
	}, nil)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	return func() error { srv.Stop(); return <-done }
}

func grpcClient(addr string, c *tls.Config, extra ...grpc.DialOption) (session, error) {
	options := []grpc.DialOption{grpc.WithTransportCredentials(credentials.NewTLS(c)), grpc.WithDisableRetry(), grpc.WithNoProxy()}
	conn, err := grpc.NewClient("passthrough:///"+addr, append(options, extra...)...)
	if err != nil {
		return session{}, err
	}
	call := func(ctx context.Context, req wire.Message) (wire.Message, error) {
		raw, err := wire.Encode(req)
		if err != nil {
			return wire.Message{}, err
		}
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		out := new(wrapperspb.BytesValue)
		if err := conn.Invoke(ctx, method, wrapperspb.Bytes(raw), out); err != nil {
			return wire.Message{}, err
		}
		return receive(req, bytes.NewReader(out.Value))
	}
	return session{call, conn.Close}, nil
}
