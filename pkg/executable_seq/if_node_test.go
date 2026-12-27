package executable_seq

import (
	"context"
	"testing"

	"github.com/miekg/dns"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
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

func TestSimpleCondition(t *testing.T) {
	matchers := map[string]Matcher{
		"a": &DummyMatcher{Matched: true}, "b": &DummyMatcher{},
		"fail": &DummyMatcher{WantErr: context.Canceled},
	}
	q := query_context.NewContext(new(dns.Msg), nil)
	for _, tt := range []struct {
		expr   string
		simple bool
	}{
		{"a", true}, {"!a", true}, {"!b", true}, {"!fail", true},
		{"a && b && fail", true}, {"b || a || fail", true},
		{"a && fail", true}, {"b || fail", true}, {"[a]", true},
		{"(a)", true}, {"((b))", true}, {"!(a)", true}, {"(!([b]))", true},
		{"(b) || (a)", true}, {"(a) && (a)", true},
		{"(!(fail))", true}, {"(a) || (fail)", true}, {"(b) && (fail)", true},
		{"((a && b) && fail)", true}, {"(b || (a || fail))", true},
		{"(a) && (fail)", true}, {"(b) || (fail)", true},
		{"a && (b || fail)", false}, {"a || b && fail", false}, {"a == b", false},
		{"!(a && b)", false}, {"(!a) || b", false}, {"a && !(b)", false},
		{"!(!a)", false}, {"((a || b) && fail)", false}, {"(a == b)", false},
	} {
		t.Run(tt.expr, func(t *testing.T) {
			m, err := newConditionMatcher(zap.NewNop(), tt.expr, matchers)
			if err != nil {
				t.Fatal(err)
			}
			if (m.simple != nil) != tt.simple {
				t.Fatal("unexpected condition path")
			}
			got, gotErr := m.Match(t.Context(), q)
			m.simple = nil
			want, wantErr := m.Match(t.Context(), q)
			if got != want || gotErr != wantErr {
				t.Fatalf("got %v, %v, want %v, %v", got, gotErr, want, wantErr)
			}
		})
	}
}

func TestSimpleConditionInvalidGrouping(t *testing.T) {
	matchers := map[string]Matcher{"a": &DummyMatcher{Matched: true}, "b": &DummyMatcher{}}
	for _, expr := range []string{"()", "a || ()", "(a)(b)", "(a) b", "a) && (b"} {
		m, err := newConditionMatcher(zap.NewNop(), expr, matchers)
		if err == nil && m.simple != nil {
			t.Errorf("unexpected simple condition for %q", expr)
		}
	}
}

func TestSimpleConditionDebug(t *testing.T) {
	level := zap.NewAtomicLevelAt(zap.InfoLevel)
	core, logs := observer.New(level)
	m, err := newConditionMatcher(zap.New(core), "(a) || (fail)", map[string]Matcher{
		"a": &DummyMatcher{Matched: true}, "fail": &DummyMatcher{WantErr: context.Canceled},
	})
	if err != nil {
		t.Fatal(err)
	}
	q := query_context.NewContext(new(dns.Msg), nil)
	for _, l := range []zapcore.Level{zap.InfoLevel, zap.DebugLevel} {
		level.SetLevel(l)
		if ok, err := m.Match(t.Context(), q); err != nil || !ok {
			t.Fatalf("match failed: %v, %v", ok, err)
		}
	}
	entries := logs.All()
	if len(entries) != 1 || entries[0].ContextMap()["a"] != "true" || entries[0].ContextMap()["fail"] != nil {
		t.Fatalf("unexpected debug logs: %v", entries)
	}
}

func BenchmarkConditionMatcher(b *testing.B) {
	for _, expr := range []string{"a", "a && b && c", "(a)", "!(no)", "(no) || (a)"} {
		b.Run(expr, func(b *testing.B) {
			yes := &DummyMatcher{Matched: true}
			m, err := newConditionMatcher(zap.NewNop(), expr, map[string]Matcher{"a": yes, "b": yes, "c": yes, "no": &DummyMatcher{}})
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
