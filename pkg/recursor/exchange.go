package recursor

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"go.uber.org/zap"

	"github.com/pmkol/mosdns-x/pkg/dnsutils"
	"github.com/pmkol/mosdns-x/pkg/lru"
	"github.com/pmkol/mosdns-x/pkg/pool"
	D "github.com/pmkol/mosdns-x/pkg/upstream/dialer"
	"github.com/pmkol/mosdns-x/pkg/upstream/transport"
)

type proto uint8

const (
	protoUDP proto = iota
	protoTCP
	protoDoT
	protoDoQ
)

const (
	dnsPort             = 53
	dotPort             = 853
	streamTransportsMax = 256
	streamIdleTimeout   = 10 * time.Second
	probeTimeout        = 4 * time.Second
)

var errMismatch = errors.New("recursor: response does not match the query")

type exchanger interface {
	exchange(ctx context.Context, addr netip.Addr, q *dns.Msg, p proto) (*dns.Msg, error)
	close() error
}

type streamClient interface {
	ExchangeContext(context.Context, *dns.Msg) (*dns.Msg, error)
	Close() error
}

type streamKey struct {
	addr  netip.Addr
	proto proto
}

type netExchanger struct {
	dialer  D.Dialer
	logger  *zap.Logger
	port    uint16
	dotPort uint16

	mu      sync.Mutex
	closed  bool
	streams *lru.LRU[streamKey, streamClient]
}

func newNetExchanger(d D.Dialer, logger *zap.Logger) *netExchanger {
	return &netExchanger{
		dialer:  d,
		logger:  logger,
		port:    dnsPort,
		dotPort: dotPort,
		streams: lru.NewLRU[streamKey, streamClient](streamTransportsMax, func(_ streamKey, t streamClient) {
			t.Close()
		}),
	}
}

func matchResponse(q, r *dns.Msg) bool {
	if r.Id != q.Id || !r.Response || len(r.Question) != 1 || len(q.Question) != 1 {
		return false
	}
	a, b := q.Question[0], r.Question[0]
	return a.Qtype == b.Qtype && a.Qclass == b.Qclass && strings.EqualFold(a.Name, b.Name)
}

func (e *netExchanger) exchange(ctx context.Context, addr netip.Addr, q *dns.Msg, p proto) (*dns.Msg, error) {
	switch p {
	case protoTCP, protoDoT, protoDoQ:
		return e.exchangeStream(ctx, streamKey{addr, p}, q)
	}
	return e.exchangeUDP(ctx, addr, q)
}

func bindContext(ctx context.Context, c net.Conn) func() bool {
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	return context.AfterFunc(ctx, func() {
		c.SetDeadline(time.Unix(1, 0))
	})
}

func (e *netExchanger) exchangeUDP(ctx context.Context, addr netip.Addr, q *dns.Msg) (*dns.Msg, error) {
	c, err := e.dialer.DialContext(ctx, "udp", netip.AddrPortFrom(addr, e.port).String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stop := bindContext(ctx, c)
	defer stop()

	if _, err := dnsutils.WriteMsgToUDP(c, q); err != nil {
		return nil, err
	}
	buf := pool.GetBuf(dns.MaxMsgSize)
	defer buf.Release()
	b := buf.Bytes()
	for {
		n, err := c.Read(b)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		r := new(dns.Msg)
		if err := r.Unpack(b[:n]); err != nil {
			continue
		}
		if !matchResponse(q, r) {
			continue
		}
		return r, nil
	}
}

func (e *netExchanger) dialTLS(ctx context.Context, addr netip.Addr) (net.Conn, error) {
	c, err := e.dialer.DialContext(ctx, "tcp", netip.AddrPortFrom(addr, e.dotPort).String())
	if err != nil {
		return nil, err
	}
	tc := tls.Client(c, &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"dot"},
		MinVersion:         tls.VersionTLS12,
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return tc, nil
}

func (e *netExchanger) streamTransport(key streamKey) (streamClient, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil, errClosed
	}
	if t, ok := e.streams.Get(key); ok {
		return t, nil
	}
	if key.proto == protoDoQ {
		t := &doqTransport{dialer: e.dialer, addr: netip.AddrPortFrom(key.addr, e.dotPort)}
		e.streams.Add(key, t)
		return t, nil
	}
	t, err := transport.NewTransport(transport.Opts{
		Logger: e.logger,
		DialFunc: func(ctx context.Context) (net.Conn, error) {
			if key.proto == protoDoT {
				return e.dialTLS(ctx, key.addr)
			}
			return e.dialer.DialContext(ctx, "tcp", netip.AddrPortFrom(key.addr, e.port).String())
		},
		WriteFunc:      dnsutils.WriteMsgToTCP,
		ReadFunc:       dnsutils.ReadMsgFromTCP,
		IdleTimeout:    streamIdleTimeout,
		EnablePipeline: true,
		MaxConns:       2,
	})
	if err != nil {
		return nil, err
	}
	e.streams.Add(key, t)
	return t, nil
}

func (e *netExchanger) exchangeStream(ctx context.Context, key streamKey, q *dns.Msg) (*dns.Msg, error) {
	t, err := e.streamTransport(key)
	if err != nil {
		return nil, err
	}
	r, err := t.ExchangeContext(ctx, q)
	if err != nil {
		return nil, err
	}
	if !matchResponse(q, r) {
		return nil, errMismatch
	}
	return r, nil
}

func probeAuthority(ctx context.Context, ex exchanger, addr netip.Addr, zone string, p proto) error {
	q := new(dns.Msg)
	q.SetQuestion(zone, dns.TypeSOA)
	q.RecursionDesired = false
	resp, err := ex.exchange(ctx, addr, q, p)
	if err != nil {
		return err
	}
	if resp == nil || !matchResponse(q, resp) || resp.Opcode != dns.OpcodeQuery || resp.Rcode != dns.RcodeSuccess || !resp.Authoritative || resp.Truncated {
		return errMismatch
	}
	for _, rr := range resp.Answer {
		if soa, ok := rr.(*dns.SOA); ok && soa.Hdr.Class == dns.ClassINET && strings.EqualFold(soa.Hdr.Name, zone) {
			return nil
		}
	}
	return errMismatch
}

func (e *netExchanger) close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.closed = true
	e.streams.Clean(func(streamKey, streamClient) bool { return true })
	return nil
}
