package responsematcher

import (
	"testing"

	"github.com/miekg/dns"

	"github.com/pmkol/mosdns-x/pkg/query_context"
)

func testRR(t testing.TB, s string) dns.RR {
	t.Helper()
	rr, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return rr
}

type validAnswerCase struct {
	name   string
	qtype  uint16
	answer []dns.RR
	want   bool
}

func (tt validAnswerCase) queryContext() *query_context.Context {
	q := new(dns.Msg).SetQuestion("example.com.", tt.qtype)
	qCtx := query_context.NewContext(q, nil)
	qCtx.SetResponse(&dns.Msg{Answer: tt.answer})
	return qCtx
}

func validAnswerCases(t testing.TB) []validAnswerCase {
	t.Helper()
	a := testRR(t, "example.com. IN A 192.0.2.1")
	aaaa := testRR(t, "example.com. IN AAAA 2001:db8::1")
	alias := testRR(t, "example.com. IN CNAME cdn.example.")
	target := testRR(t, "cdn.example. IN A 192.0.2.2")
	secondTarget := testRR(t, "cdn.example. IN A 192.0.2.4")
	target6 := testRR(t, "cdn.example. IN AAAA 2001:db8::2")
	next := testRR(t, "cdn.example. IN CNAME edge.example.")
	edge := testRR(t, "edge.example. IN A 192.0.2.3")
	cycle := testRR(t, "cdn.example. IN CNAME example.com.")
	wrongClass := dns.Copy(target)
	wrongClass.Header().Class = dns.ClassCHAOS
	otherClassAlias := dns.Copy(alias)
	otherClassAlias.Header().Class = dns.ClassCHAOS
	otherAlias := testRR(t, "example.com. IN CNAME edge.example.")

	return []validAnswerCase{
		{"empty", dns.TypeA, nil, false},
		{"direct A", dns.TypeA, []dns.RR{a}, true},
		{"direct AAAA", dns.TypeAAAA, []dns.RR{aaaa}, true},
		{"canonical name", dns.TypeA, []dns.RR{testRR(t, "EXAMPLE.com. IN A 192.0.2.4")}, true},
		{"wrong name", dns.TypeA, []dns.RR{target}, false},
		{"wrong type", dns.TypeA, []dns.RR{aaaa}, false},
		{"CNAME only", dns.TypeA, []dns.RR{alias}, false},
		{"CNAME query", dns.TypeCNAME, []dns.RR{alias}, true},
		{"first matches", dns.TypeA, []dns.RR{a, edge, target}, true},
		{"later matches", dns.TypeA, []dns.RR{edge, a}, true},
		{"CNAME then A", dns.TypeA, []dns.RR{alias, target}, true},
		{"AAAA then CNAME", dns.TypeAAAA, []dns.RR{target6, alias}, true},
		{"CNAME multiple addresses", dns.TypeA, []dns.RR{alias, target, secondTarget}, true},
		{"different alias class", dns.TypeA, []dns.RR{otherClassAlias, target}, true},
		{"last alias matches", dns.TypeA, []dns.RR{otherAlias, alias, target}, true},
		{"last alias misses", dns.TypeA, []dns.RR{alias, otherAlias, target}, false},
		{"wrong target", dns.TypeA, []dns.RR{alias, edge}, false},
		{"wrong alias", dns.TypeA, []dns.RR{next, edge}, false},
		{"wrong target type", dns.TypeA, []dns.RR{alias, target6}, false},
		{"wrong target class", dns.TypeA, []dns.RR{wrongClass, alias}, false},
		{"canonical target", dns.TypeA, []dns.RR{testRR(t, "example.com. IN CNAME CDN.example."), target}, true},
		{"unordered chain", dns.TypeA, []dns.RR{edge, next, alias}, true},
		{"cycle", dns.TypeA, []dns.RR{alias, cycle}, false},
		{"cycle with answer", dns.TypeA, []dns.RR{alias, cycle, target}, true},
	}
}

func TestValidAnswer(t *testing.T) {
	for _, tt := range validAnswerCases(t) {
		t.Run(tt.name, func(t *testing.T) {
			got, err := new(hasValidAnswer).Match(t.Context(), tt.queryContext())
			if err != nil || got != tt.want {
				t.Fatalf("got %v, err=%v, want %v", got, err, tt.want)
			}
		})
	}
}

func TestValidAnswerQuestions(t *testing.T) {
	m := new(hasValidAnswer)
	q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	qCtx := query_context.NewContext(q, nil)
	if m.match(qCtx) {
		t.Fatal("matched without a response")
	}
	r := new(dns.Msg).SetRcode(q, dns.RcodeServerFailure)
	r.Truncated = true
	r.Answer = []dns.RR{testRR(t, "example.com. IN A 192.0.2.1")}
	qCtx.SetResponse(r)
	if !m.match(qCtx) {
		t.Fatal("response flags changed the answer match")
	}
	q.Question = nil
	if m.match(qCtx) {
		t.Fatal("matched without a question")
	}
	q.Question = []dns.Question{{Name: "example.com.", Qtype: dns.TypeA, Qclass: dns.ClassCHAOS}}
	if m.match(qCtx) {
		t.Fatal("matched a different class")
	}
	q.Question = append(q.Question, dns.Question{Name: "example.com", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	if !m.match(qCtx) {
		t.Fatal("missed second question without trailing dot")
	}
}

func BenchmarkValidAnswer(b *testing.B) {
	for _, tt := range validAnswerCases(b) {
		b.Run(tt.name, func(b *testing.B) {
			m := new(hasValidAnswer)
			qCtx := tt.queryContext()
			b.ReportAllocs()
			for b.Loop() {
				m.match(qCtx)
			}
		})
	}
}
