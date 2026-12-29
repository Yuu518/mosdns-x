package recursor

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"go.uber.org/zap"

	"github.com/pmkol/mosdns-x/pkg/dnsutils"
	D "github.com/pmkol/mosdns-x/pkg/upstream/dialer"
	"github.com/pmkol/mosdns-x/pkg/utils"
)

func TestDoQExchange(t *testing.T) {
	cert, err := utils.GenerateCertificate("test")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"doq"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept(ctx)
		if err != nil {
			done <- err
			return
		}
		for range 4 {
			stream, err := conn.AcceptStream(ctx)
			if err != nil {
				done <- err
				return
			}
			q, _, err := dnsutils.ReadMsgFromTCP(stream)
			if err != nil {
				done <- err
				return
			}
			var b [1]byte
			if _, err := stream.Read(b[:]); err != io.EOF || q.Id != 0 {
				done <- errors.New("invalid DoQ framing or ID")
				return
			}
			m := new(dns.Msg).SetReply(q)
			m.Authoritative = true
			switch q.Question[0].Name {
			case "cancel.test.":
				close(started)
				continue
			case "bad.test.":
				m.Id = 1
			default:
				m.Answer = mustParseRRs("doq.test. 60 SOA ns.doq.test. admin.doq.test. 1 60 60 60 60\n")
			}
			if _, err := dnsutils.WriteMsgToTCP(stream, m); err != nil {
				done <- err
				return
			}
			if err := stream.Close(); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	d, err := D.NewDialer(D.DialerOpts{Dialer: &net.Dialer{}})
	if err != nil {
		t.Fatal(err)
	}
	ex := newNetExchanger(d, zap.NewNop())
	defer ex.close()
	ex.dotPort = uint16(listener.Addr().(*net.UDPAddr).Port)
	a := netip.MustParseAddr("127.0.0.1")
	if err := probeAuthority(ctx, ex, a, "doq.test.", protoDoQ); err != nil {
		t.Fatal(err)
	}
	child, stop := context.WithCancel(ctx)
	defer stop()
	canceled := make(chan error, 1)
	go func() {
		_, err := ex.exchange(child, a, query("cancel.test.", dns.TypeA, false), protoDoQ)
		canceled <- err
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	stop()
	if err := <-canceled; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled DoQ: %v", err)
	}
	q := query("doq.test.", dns.TypeSOA, false)
	q.Id = 427
	resp, err := ex.exchange(ctx, a, q, protoDoQ)
	if err != nil || !matchResponse(q, resp) || q.Id != 427 {
		t.Fatalf("reused exchange: %v, %v", resp, err)
	}
	if _, err := ex.exchange(ctx, a, query("bad.test.", dns.TypeA, false), protoDoQ); err != errMismatch {
		t.Fatalf("invalid DoQ ID: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	ex.close()
	if _, err := ex.exchange(ctx, a, q, protoDoQ); err != errClosed {
		t.Fatal(err)
	}
}
