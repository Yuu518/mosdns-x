package query_summary

import (
	"context"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/pmkol/mosdns-x/coremain"
	"github.com/pmkol/mosdns-x/pkg/executable_seq"
	C "github.com/pmkol/mosdns-x/pkg/query_context"
)

func testLogger(lg *zap.Logger, msg string) *logger {
	return newLogger(coremain.NewBP("test", PluginType, lg, nil), &Args{Msg: msg}).(*logger)
}

func TestSummaryError(t *testing.T) {
	for _, level := range []zap.AtomicLevel{zap.NewAtomicLevelAt(zap.InfoLevel), zap.NewAtomicLevelAt(zap.WarnLevel)} {
		core, logs := observer.New(level)
		l := testLogger(zap.New(core), "")
		fail := executable_seq.WrapExecutable(&executable_seq.DummyExecutable{WantErr: context.Canceled})
		for n := 0; n <= 2; n++ {
			q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
			q.Question = append(q.Question, q.Question[0])[:n]
			if err := l.Exec(t.Context(), C.NewContext(q, nil), fail); err != context.Canceled {
				t.Errorf("%d questions: expected downstream error, got %v", n, err)
			}
		}
		if level.Enabled(zap.InfoLevel) {
			if logs.Len() != 1 || logs.All()[0].ContextMap()["error"] != context.Canceled.Error() {
				t.Fatalf("unexpected error logs: %v", logs.All())
			}
		} else if logs.Len() != 0 {
			t.Fatal("logged with info disabled")
		}
	}
}

func TestSummaryNoResponse(t *testing.T) {
	core, logs := observer.New(zap.InfoLevel)
	l := testLogger(zap.New(core), "")
	q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	if err := l.Exec(t.Context(), C.NewContext(q, nil), nil); err != nil {
		t.Fatal(err)
	}
	if logs.Len() != 1 || logs.All()[0].ContextMap()["resp_rcode"] != int64(-1) {
		t.Fatalf("unexpected summary without response: %v", logs.All())
	}
}

func TestSummaryFields(t *testing.T) {
	core, logs := observer.New(zap.InfoLevel)
	l := testLogger(zap.New(core), "test")
	for _, protocol := range []string{C.ProtocolUDP, C.ProtocolH3} {
		q := new(dns.Msg).SetQuestion("example.com.", dns.TypeAAAA)
		meta := C.NewRequestMeta(netip.MustParseAddr("192.0.2.1"))
		meta.SetProtocol(protocol)
		meta.SetServerName("dns.example.com")
		qCtx := C.NewContext(q, meta)
		qCtx.SetResponse(new(dns.Msg).SetReply(q))
		if err := l.Exec(t.Context(), qCtx, nil); err != nil {
			t.Fatal(err)
		}
		entries := logs.TakeAll()
		if len(entries) != 1 || entries[0].Message != "test" {
			t.Fatalf("unexpected summary: %v", entries)
		}
		fields := entries[0].ContextMap()
		if fields["protocol"] != protocol || fields["client"] != "192.0.2.1" || fields["qname"] != "example.com." || fields["resp_rcode"] != int64(0) {
			t.Fatalf("unexpected fields: %v", fields)
		}
		if protocol == C.ProtocolUDP && fields["server_name"] != nil || protocol == C.ProtocolH3 && fields["server_name"] != "dns.example.com" {
			t.Fatalf("unexpected server name: %v", fields)
		}
	}
}

func BenchmarkSummaryDisabled(b *testing.B) {
	core, _ := observer.New(zap.WarnLevel)
	l := testLogger(zap.New(core), "")
	qCtx := C.NewContext(new(dns.Msg).SetQuestion("example.com.", dns.TypeA), nil)
	b.ReportAllocs()
	for b.Loop() {
		if err := l.Exec(b.Context(), qCtx, nil); err != nil {
			b.Fatal(err)
		}
	}
}
