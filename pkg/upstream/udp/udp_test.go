package udp

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestUnclaimReusedID(t *testing.T) {
	u := &Upstream{pending: make(map[uint16]*pendingEntry)}
	q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	id, first, err := u.claimID(q, nil)
	if err != nil {
		t.Fatal(err)
	}
	q.Id = id
	r := new(dns.Msg).SetReply(q)
	r.Truncated = true
	u.deliver(r)
	select {
	case got := <-first.ch:
		if got != r {
			t.Fatal("unexpected first response")
		}
	default:
		t.Fatal("missing first response")
	}

	second := make(chan *dns.Msg, 1)
	u.pending[id] = &pendingEntry{ch: second}
	u.unclaimID(id, first.ch)
	reply := new(dns.Msg).SetReply(q)
	u.deliver(reply)
	select {
	case got := <-second:
		if got != reply {
			t.Fatal("unexpected response for reused ID")
		}
	default:
		t.Fatal("missing response for reused ID")
	}
}

func TestExchangeCanceled(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	u, err := NewUDPUpstream(func(context.Context) (net.Conn, error) {
		return client, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := u.ExchangeContext(ctx, new(dns.Msg).SetQuestion("example.com.", dns.TypeA))
		done <- err
	}()
	server.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := server.Read(make([]byte, dns.MinMsgSize)); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	u.pendingMu.Lock()
	defer u.pendingMu.Unlock()
	if len(u.pending) != 0 {
		t.Fatal("ID still pending after cancellation")
	}
}

func TestExchangePropagatesReadError(t *testing.T) {
	client, server := net.Pipe()
	u, err := NewUDPUpstream(func(context.Context) (net.Conn, error) {
		return client, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()

	go func() {
		_, _ = server.Read(make([]byte, dns.MinMsgSize))
		_ = server.Close()
	}()

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_, err = u.ExchangeContext(ctx, new(dns.Msg).SetQuestion("example.com.", dns.TypeA))
	if err == nil {
		t.Fatal("expected read error")
	}
	if err.Error() == "connection closed or read error" {
		t.Fatalf("expected underlying read error, got generic %v", err)
	}
}
