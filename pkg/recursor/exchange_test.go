package recursor

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
)

type udpReplyConn struct {
	net.Conn
	reply []byte
	read  bool
}

func (c *udpReplyConn) DialContext(context.Context, string, string) (net.Conn, error) {
	c.read = false
	return c, nil
}

func (c *udpReplyConn) Read(p []byte) (int, error) {
	if c.read {
		return 0, io.EOF
	}
	c.read = true
	if len(p) < len(c.reply) {
		return 0, io.ErrShortBuffer
	}
	return copy(p, c.reply), nil
}

func (c *udpReplyConn) Write(p []byte) (int, error) {
	return len(p), nil
}

func (c *udpReplyConn) Close() error {
	return nil
}

func TestExchangeUDPLargeReply(t *testing.T) {
	conn := new(udpReplyConn)
	ex := &netExchanger{dialer: conn, port: dnsPort}
	addr := netip.MustParseAddr("192.0.2.1")
	q := query("www.example.", dns.TypeA, false)
	r := new(dns.Msg).SetReply(q)
	r.SetEdns0(dns.MaxMsgSize, false)
	padding := make([]byte, 48*1024)
	r.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_PADDING{Padding: padding}}
	var replies []*dns.Msg
	for i := range 2 {
		padding[0] = byte(i)
		wire, err := r.Pack()
		if err != nil {
			t.Fatal(err)
		}
		conn.reply = wire
		got, err := ex.exchangeUDP(context.Background(), addr, q)
		if err != nil {
			t.Fatal(err)
		}
		replies = append(replies, got)
	}
	for i, reply := range replies {
		got := reply.IsEdns0().Option[0].(*dns.EDNS0_PADDING).Padding
		if len(got) != len(padding) || got[0] != byte(i) {
			t.Fatalf("unexpected padding in reply %d", i)
		}
	}
}

func BenchmarkExchangeUDP(b *testing.B) {
	q := query("www.example.", dns.TypeA, false)
	r := new(dns.Msg).SetReply(q)
	r.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: "www.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
		A:   net.IPv4(192, 0, 2, 1),
	}}
	wire, err := r.Pack()
	if err != nil {
		b.Fatal(err)
	}
	ex := &netExchanger{dialer: &udpReplyConn{reply: wire}, port: dnsPort}
	addr := netip.MustParseAddr("192.0.2.2")
	b.ReportAllocs()
	for b.Loop() {
		got, err := ex.exchangeUDP(context.Background(), addr, q)
		if err != nil || len(got.Answer) != 1 || !got.Answer[0].(*dns.A).A.Equal(net.IPv4(192, 0, 2, 1)) {
			b.Fatalf("unexpected reply: %v, err=%v", got, err)
		}
	}
}
