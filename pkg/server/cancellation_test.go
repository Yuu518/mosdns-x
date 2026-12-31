package server

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/pmkol/mosdns-x/pkg/dnsutils"
	"github.com/pmkol/mosdns-x/pkg/executable_seq"
	"github.com/pmkol/mosdns-x/pkg/query_context"
	"github.com/pmkol/mosdns-x/pkg/server/dns_handler"
	"github.com/pmkol/mosdns-x/pkg/server/http_handler"
)

type entryFunc func(context.Context) error

func (f entryFunc) Exec(ctx context.Context, _ *query_context.Context, _ executable_seq.ExecutableChainNode) error {
	return f(ctx)
}

func TestEntryCancellation(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	h, err := dns_handler.NewEntryHandler(dns_handler.EntryHandlerOpts{
		Logger: zap.New(core),
		Entry: entryFunc(func(ctx context.Context) error {
			calls++
			cancel()
			return ctx.Err()
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	for range 2 {
		if r, err := h.ServeDNS(ctx, q, nil); err != context.Canceled || r != nil {
			t.Fatalf("unexpected response: %v, %v", r, err)
		}
	}
	if calls != 1 || logs.Len() != 0 {
		t.Fatalf("calls=%d, warnings=%v", calls, logs.All())
	}
}

func TestEntryTimeoutStillReturnsServfail(t *testing.T) {
	for _, failure := range []entryFunc{
		func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() },
		func(context.Context) error { return context.Canceled },
	} {
		core, logs := observer.New(zap.WarnLevel)
		h, err := dns_handler.NewEntryHandler(dns_handler.EntryHandlerOpts{
			Logger: zap.New(core), Entry: failure, QueryTimeout: 10 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
		r, err := h.ServeDNS(t.Context(), q, nil)
		if err != nil || r == nil || r.Rcode != dns.RcodeServerFailure || logs.Len() != 1 {
			t.Fatalf("response=%v, err=%v, warnings=%v", r, err, logs.All())
		}
	}
}

func newDoHRequest(t *testing.T, ctx context.Context) *http.Request {
	t.Helper()
	q, err := new(dns.Msg).SetQuestion("example.com.", dns.TypeA).Pack()
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/dns-query", bytes.NewReader(q))
	r.Header.Set("Content-Type", "application/dns-message")
	return r
}

func newDoHHandler(t *testing.T, h dns_handler.Handler, logger *zap.Logger) *sHandler {
	t.Helper()
	handler, err := http_handler.NewHandler(http_handler.HandlerOpts{DNSHandler: h, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	return &sHandler{handler}
}

func TestDoHCancellation(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	h := &blockingHandler{started: make(chan context.Context, 1)}
	handler := newDoHHandler(t, h, zap.New(core))
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	r := newDoHRequest(t, ctx)
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler.ServeHTTP(w, r)
	}()
	select {
	case <-h.started:
		cancel()
	case <-ctx.Done():
		t.Fatal("handler did not start")
	}
	<-done
	if w.Body.Len() != 0 || w.Code != http.StatusOK || logs.Len() != 0 {
		t.Fatalf("unexpected write or warning: %v, %v", w, logs.All())
	}
}

func TestDoHRequestDeadline(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	h, err := dns_handler.NewEntryHandler(dns_handler.EntryHandlerOpts{
		Logger: zap.New(core), Entry: entryFunc(func(ctx context.Context) error {
			<-ctx.Done()
			return ctx.Err()
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := newDoHHandler(t, h, zap.New(core))
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, newDoHRequest(t, ctx))
	resp := new(dns.Msg)
	if err := resp.Unpack(w.Body.Bytes()); err != nil || resp.Rcode != dns.RcodeServerFailure || logs.Len() != 1 {
		t.Fatalf("response=%v, error=%v, warnings=%v", resp, err, logs.All())
	}
}

func TestDoHMalformedRequest(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	handler := newDoHHandler(t, new(dns_handler.DummyServerHandler), zap.New(core))
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/dns-query", http.NoBody)
	r.Header.Set("Content-Type", "application/dns-message")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest || logs.Len() != 1 {
		t.Fatalf("status=%d, warnings=%v", w.Code, logs.All())
	}
}

func TestTCPClientCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		core, logs := observer.New(zap.WarnLevel)
		h := &blockingHandler{started: make(chan context.Context, 1)}
		s := NewServer(ServerOpts{DNSHandler: h, Logger: zap.New(core)})
		server, client := net.Pipe()
		defer client.Close()
		go s.handleConnectionTcp(t.Context(), &TCPConn{Conn: server, handler: h})
		q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
		if _, err := dnsutils.WriteMsgToTCP(client, q); err != nil {
			t.Fatal(err)
		}
		ctx := <-h.started
		client.Close()
		synctest.Wait()
		if ctx.Err() != context.Canceled || logs.Len() != 0 {
			t.Fatalf("context error=%v, warnings=%v", ctx.Err(), logs.All())
		}
	})
}

func TestTCPIdleTimeoutAfterLastResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &blockingHandler{started: make(chan context.Context), release: make(chan struct{})}
		s := NewServer(ServerOpts{DNSHandler: h, IdleTimeout: time.Second})
		server, client := net.Pipe()
		defer client.Close()
		go s.handleConnectionTcp(t.Context(), &TCPConn{Conn: server, handler: h})
		var ctx context.Context
		for range 2 {
			q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
			if _, err := dnsutils.WriteMsgToTCP(client, q); err != nil {
				t.Fatal(err)
			}
			ctx = <-h.started
		}
		for range 2 {
			time.Sleep(2 * time.Second)
			if ctx.Err() != nil {
				t.Fatal("idle timeout canceled an active query")
			}
			h.release <- struct{}{}
			if _, _, err := dnsutils.ReadMsgFromTCP(client); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(2 * time.Second)
		if ctx.Err() == nil {
			t.Fatal("idle connection stayed open")
		}
	})
}
