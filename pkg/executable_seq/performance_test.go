package executable_seq

import (
	"context"
	"testing"
	"time"

	"github.com/miekg/dns"
	"go.uber.org/zap"

	"github.com/pmkol/mosdns-x/pkg/query_context"
)

func BenchmarkSimpleCondition(b *testing.B) {
	yes := &DummyMatcher{Matched: true}
	no := &DummyMatcher{}
	for _, expr := range []string{"a", "!b", "a && c && a", "b || b || a", "a && (b || c)"} {
		b.Run(expr, func(b *testing.B) {
			m, err := newConditionMatcher(zap.NewNop(), expr, map[string]Matcher{"a": yes, "b": no, "c": yes})
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				q := query_context.NewContext(new(dns.Msg), nil)
				for pb.Next() {
					if ok, err := m.Match(b.Context(), q); err != nil || !ok {
						b.Errorf("unexpected match: %v, %v", ok, err)
						return
					}
				}
			})
		})
	}
}

type fallbackReply struct {
	NodeLinker
	reply *dns.Msg
}

func (n *fallbackReply) Exec(_ context.Context, q *query_context.Context, _ ExecutableChainNode) error {
	q.SetResponse(n.reply)
	return nil
}

func BenchmarkFastFallback(b *testing.B) {
	for _, branch := range []string{"Primary", "Secondary"} {
		b.Run(branch, func(b *testing.B) {
			ctx, cancel := context.WithTimeout(b.Context(), time.Hour)
			defer cancel()
			reply := new(dns.Msg)
			primary := &fallbackReply{}
			if branch == "Primary" {
				primary.reply = reply
			}
			f := &FallbackNode{primary: primary, secondary: &fallbackReply{reply: reply}, fastFallbackDuration: time.Second, logger: zap.NewNop()}
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				q := query_context.NewContext(new(dns.Msg).SetQuestion("example.org.", dns.TypeA), nil)
				for pb.Next() {
					q.SetResponse(nil)
					if err := f.Exec(ctx, q, nil); err != nil || q.R() == nil {
						b.Errorf("fallback failed: %v", err)
						return
					}
				}
			})
		})
	}
}
