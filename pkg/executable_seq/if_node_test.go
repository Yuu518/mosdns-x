package executable_seq

import (
	"context"
	"testing"

	"github.com/miekg/dns"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/pmkol/mosdns-x/pkg/query_context"
)

func TestConditionMatcherShortCircuit(t *testing.T) {
	core, logs := observer.New(zap.DebugLevel)
	first := &DummyMatcher{Matched: true}
	second := &DummyMatcher{Matched: true}
	m, err := newConditionMatcher(zap.New(core), "first && (second || third)", map[string]Matcher{
		"first": first, "second": second, "third": &DummyMatcher{WantErr: context.Canceled},
	})
	if err != nil {
		t.Fatal(err)
	}
	qCtx := query_context.NewContext(new(dns.Msg), nil)
	if ok, err := m.Match(t.Context(), qCtx); !ok || err != nil {
		t.Fatalf("expected match, got %v, %v", ok, err)
	}
	second.Matched = false
	if _, err := m.Match(t.Context(), qCtx); err != context.Canceled {
		t.Fatalf("expected matcher error, got %v", err)
	}
	first.Matched = false
	if ok, err := m.Match(t.Context(), qCtx); ok || err != nil {
		t.Fatalf("expected short circuit, got %v, %v", ok, err)
	}
	entries := logs.All()
	if len(entries) != 2 || entries[0].ContextMap()["second"] != "true" {
		t.Fatalf("unexpected condition logs: %v", entries)
	}
	fields := entries[1].ContextMap()
	if fields["first"] != "false" || fields["result"] != false || fields["second"] != nil || fields["third"] != nil {
		t.Fatalf("unexpected short circuit log: %v", fields)
	}
}

func BenchmarkConditionMatcher(b *testing.B) {
	for _, expr := range []string{"a", "a && b && c"} {
		b.Run(expr, func(b *testing.B) {
			yes := &DummyMatcher{Matched: true}
			m, err := newConditionMatcher(zap.NewNop(), expr, map[string]Matcher{"a": yes, "b": yes, "c": yes})
			if err != nil {
				b.Fatal(err)
			}
			qCtx := query_context.NewContext(new(dns.Msg), nil)
			b.ReportAllocs()
			for b.Loop() {
				if ok, err := m.Match(b.Context(), qCtx); err != nil || !ok {
					b.Fatal(err)
				}
			}
		})
	}
}
