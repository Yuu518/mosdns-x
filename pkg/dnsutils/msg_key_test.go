package dnsutils

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestQueryKeyWireCompatibility(t *testing.T) {
	check := func(q *dns.Msg) {
		t.Helper()
		const salt = 0x9a31
		wire, wantErr := q.Copy().Pack()
		got, err := GetMsgKey(q, salt)
		if err != wantErr {
			t.Fatalf("unexpected error for %v: %v, want %v", q.Question, err, wantErr)
		}
		if err == nil {
			binary.BigEndian.PutUint16(wire, salt)
			if got != string(wire) {
				t.Fatalf("key %x differs from wire %x", got, wire)
			}
		}
	}
	for _, name := range []string{"example.org.", "MiXed.Example.", ".", "", "missing-dot", "bad..name.", "test\\.dot.", "a\\046b.", strings.Repeat("x", 64) + "."} {
		q := new(dns.Msg).SetQuestion(name, dns.TypeAAAA)
		q.Question[0].Qclass = dns.ClassCHAOS
		check(q)
		q.Compress = true
		q.RecursionDesired = false
		check(q)
	}
	q := new(dns.Msg).SetQuestion("example.org.", dns.TypeA)
	for _, flag := range []*bool{&q.Zero, &q.AuthenticatedData, &q.CheckingDisabled, &q.Truncated, &q.Authoritative, &q.RecursionAvailable, &q.Response} {
		*flag = true
		check(q)
		*flag = false
	}
	q.Opcode = dns.OpcodeStatus
	check(q)
	q.Opcode = dns.OpcodeQuery
	q.Rcode = dns.RcodeNameError
	check(q)
	q.Rcode = dns.RcodeSuccess
	q.SetEdns0(1232, true)
	AddECS(q.IsEdns0(), NewEDNS0Subnet(net.IP{192, 0, 2, 0}, 24, false), true)
	check(q)
	q.Question = append(q.Question, q.Question[0])
	check(q)
}

func BenchmarkQueryKey(b *testing.B) {
	for _, kind := range []string{"Simple", "EDNS"} {
		b.Run(kind, func(b *testing.B) {
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				q := new(dns.Msg).SetQuestion("www.example.org.", dns.TypeAAAA)
				if kind == "EDNS" {
					q.SetEdns0(1232, true)
				}
				for pb.Next() {
					if key, err := GetMsgKey(q, 0); err != nil || key == "" {
						b.Errorf("empty key: %v", err)
						return
					}
				}
			})
		})
	}
}
