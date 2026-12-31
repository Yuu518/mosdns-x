package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/pmkol/mosdns-x/pkg/dnsutils"
	"github.com/pmkol/mosdns-x/pkg/query_context"
)

type blockingHandler struct {
	started chan context.Context
	release chan struct{}
}

func (h *blockingHandler) ServeDNS(ctx context.Context, q *dns.Msg, _ *query_context.RequestMeta) (*dns.Msg, error) {
	h.started <- ctx
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-h.release:
		return new(dns.Msg).SetReply(q), nil
	}
}

func TestDoQStreamCancellation(t *testing.T) {
	cert, err := tls.LoadX509KeyPair("testdata/test.test.cert", "testdata/test.test.key")
	if err != nil {
		t.Fatal(err)
	}
	protos := []string{"doq"}
	l, err := quic.ListenAddrEarly("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: protos}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := &blockingHandler{started: make(chan context.Context, 2), release: make(chan struct{})}
	core, logs := observer.New(zap.WarnLevel)
	const idleTimeout = 250 * time.Millisecond
	s := NewServer(ServerOpts{DNSHandler: h, Logger: zap.New(core), IdleTimeout: idleTimeout})
	done := make(chan error, 1)
	go func() { done <- s.ServeQUIC(l) }()
	defer func() {
		s.Close()
		if err := <-done; err != ErrServerClosed {
			t.Errorf("unexpected server exit: %v", err)
		}
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	conn, err := quic.DialAddr(ctx, l.Addr().String(), &tls.Config{RootCAs: roots, ServerName: "test.test", NextProtos: protos}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	query := func(name string) (*quic.Stream, context.Context) {
		t.Helper()
		stream, err := conn.OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		stream.SetDeadline(time.Now().Add(5 * time.Second))
		q := new(dns.Msg).SetQuestion(name, dns.TypeA)
		q.Id = 0
		if _, err := dnsutils.WriteMsgToTCP(stream, q); err != nil {
			t.Fatal(err)
		}
		if err := stream.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case branch := <-h.started:
			return stream, branch
		case <-ctx.Done():
			t.Fatal("query did not start")
			return nil, nil
		}
	}
	first, firstCtx := query("first.test.")
	second, secondCtx := query("second.test.")
	first.CancelRead(3)
	select {
	case <-firstCtx.Done():
	case <-ctx.Done():
		t.Fatal("client cancellation did not reach the handler")
	}
	select {
	case <-secondCtx.Done():
		t.Fatal("sibling stream was canceled")
	case <-time.After(2 * idleTimeout):
	}
	close(h.release)
	r, _, err := dnsutils.ReadMsgFromTCP(second)
	if err != nil || len(r.Question) != 1 || r.Question[0].Name != "second.test." {
		t.Fatalf("unexpected sibling response: %v, %v", r, err)
	}
	if logs.Len() != 0 {
		t.Fatalf("unexpected warnings: %v", logs.All())
	}
}
