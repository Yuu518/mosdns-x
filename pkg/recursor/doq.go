package recursor

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"sync"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"

	"github.com/pmkol/mosdns-x/pkg/dnsutils"
	D "github.com/pmkol/mosdns-x/pkg/upstream/dialer"
)

type doqTransport struct {
	dialer  D.Dialer
	addr    netip.AddrPort
	mu      sync.Mutex
	conn    *quic.Conn
	dialing chan struct{}
	cancel  context.CancelFunc
	closed  bool
}

func (t *doqTransport) dial(ctx context.Context) (*quic.Conn, error) {
	c, err := t.dialer.DialContext(ctx, "udp", t.addr.String())
	if err != nil {
		return nil, err
	}
	pc, ok := c.(net.PacketConn)
	if _, raw := c.(*net.UDPConn); raw || !ok {
		pc = connectedUDP{c}
	}
	conn, err := quic.Dial(ctx, pc, c.RemoteAddr(), &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"doq"},
	}, &quic.Config{MaxIdleTimeout: streamIdleTimeout, HandshakeIdleTimeout: probeTimeout, MaxIncomingStreams: -1, MaxIncomingUniStreams: -1})
	if err != nil {
		c.Close()
		return nil, err
	}
	context.AfterFunc(conn.Context(), func() { c.Close() })
	return conn, nil
}

type connectedUDP struct{ net.Conn }

func (c connectedUDP) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := c.Read(b)
	return n, c.RemoteAddr(), err
}

func (c connectedUDP) WriteTo(b []byte, _ net.Addr) (int, error) { return c.Write(b) }

func (t *doqTransport) connection(ctx context.Context) (*quic.Conn, error) {
	for {
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			return nil, errClosed
		}
		if c := t.conn; c != nil && c.Context().Err() == nil {
			t.mu.Unlock()
			return c, nil
		}
		if done := t.dialing; done != nil {
			t.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-done:
				continue
			}
		}
		dialCtx, cancel := context.WithCancel(ctx)
		t.dialing = make(chan struct{})
		t.cancel = cancel
		t.mu.Unlock()
		conn, err := t.dial(dialCtx)
		cancel()
		t.mu.Lock()
		close(t.dialing)
		t.dialing = nil
		t.cancel = nil
		if t.closed {
			t.mu.Unlock()
			if conn != nil {
				conn.CloseWithError(0, "")
			}
			return nil, errClosed
		}
		t.conn = conn
		t.mu.Unlock()
		return conn, err
	}
}

func (t *doqTransport) Close() error {
	t.mu.Lock()
	t.closed = true
	if t.cancel != nil {
		t.cancel()
	}
	c := t.conn
	t.conn = nil
	t.mu.Unlock()
	if c != nil {
		return c.CloseWithError(0, "")
	}
	return nil
}

func (t *doqTransport) ExchangeContext(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	conn, err := t.connection(ctx)
	if err != nil {
		return nil, err
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { stream.CancelRead(3); stream.CancelWrite(3) })
	defer stop()
	msg := *q
	msg.Id = 0
	if _, err := dnsutils.WriteMsgToTCP(stream, &msg); err != nil {
		stream.CancelWrite(1)
		stream.CancelRead(1)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if err := stream.Close(); err != nil {
		stream.CancelRead(1)
		return nil, err
	}
	resp, _, err := dnsutils.ReadMsgFromTCP(stream)
	if err != nil {
		stream.CancelRead(1)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	var extra [1]byte
	n, err := stream.Read(extra[:])
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil && err != io.EOF {
		return nil, err
	}
	if n != 0 || err != io.EOF || resp.Id != 0 {
		conn.CloseWithError(2, "invalid DoQ response")
		return nil, errMismatch
	}
	resp.Id = q.Id
	return resp, nil
}
