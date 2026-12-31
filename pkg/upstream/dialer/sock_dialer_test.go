package dialer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"testing/iotest"
	"time"
)

func TestSocksFragmentedResponse(t *testing.T) {
	const addr = "[2001:db8::1]:1080"
	s, err := ParseSocksAddr(addr)
	if err != nil {
		t.Fatal(err)
	}
	reply := append([]byte{Version5, MethodUserPass, Version1, AuthSucceeded, Version5, DialSucceeded, Reversed}, s.Slice()...)
	conn := struct {
		io.Reader
		io.Writer
	}{iotest.OneByteReader(bytes.NewReader(reply)), io.Discard}
	d := &SocksDialer{username: "test", password: "test"}
	bind, err := d.handshake(conn, "udp", s)
	if err != nil || bind.String() != addr {
		t.Fatalf("address=%v, err=%v", bind, err)
	}
}

func TestSocksHandshakeCanceled(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	d, err := newSocksDialer(&net.Dialer{}, l.Addr().String(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := d.DialContext(ctx, "udp", "192.0.2.1:53")
		done <- err
	}()
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(conn, make([]byte, 3)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected cancellation, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("handshake did not stop")
	}
}
