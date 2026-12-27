package fastforward

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/pmkol/mosdns-x/pkg/query_context"
)

func BenchmarkForwardQuery(b *testing.B) {
	for _, mode := range []string{"Simple", "WithState"} {
		b.Run(mode, func(b *testing.B) {
			f := testForward(b, &testUpstream{exchange: func(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
				return new(dns.Msg).SetReply(q), nil
			}})
			var workers atomic.Uint32
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				q := new(dns.Msg).SetQuestion(fmt.Sprintf("www%d.example.org.", workers.Add(1)), dns.TypeA)
				qCtx := query_context.NewContext(q, nil)
				if mode == "WithState" {
					qCtx.AddMark(1)
					qCtx.SetResponse(new(dns.Msg).SetReply(q))
				}
				for pb.Next() {
					ctx, cancel := context.WithTimeout(b.Context(), 5*time.Second)
					_, err := f.exchange(ctx, qCtx)
					cancel()
					if err != nil {
						b.Error(err)
						return
					}
				}
			})
		})
	}
}
