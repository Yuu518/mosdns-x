package cache

import (
	"context"
	"fmt"
	"net"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"

	"github.com/pmkol/mosdns-x/pkg/executable_seq"
	"github.com/pmkol/mosdns-x/pkg/query_context"
)

type cacheReply struct {
	executable_seq.NodeLinker
	r *dns.Msg
}

func (n *cacheReply) Exec(_ context.Context, q *query_context.Context, _ executable_seq.ExecutableChainNode) error {
	q.SetResponse(n.r)
	return nil
}

func BenchmarkCachePath(b *testing.B) {
	for _, path := range []string{"Store", "CompressedStore", "Hit", "Miss", "ManyRR"} {
		b.Run(path, func(b *testing.B) {
			c := newTestCache(b, 0)
			c.args.CompressResp = path == "CompressedStore"
			var workers atomic.Uint32
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				name := fmt.Sprintf("www%d.example.org.", workers.Add(1))
				q := new(dns.Msg).SetQuestion(name, dns.TypeA)
				qCtx := query_context.NewContext(q, nil)
				r := new(dns.Msg).SetReply(q)
				count := 1
				if path == "ManyRR" {
					count = 32
				}
				for i := range count {
					r.Answer = append(r.Answer, &dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 600}, A: net.IP{192, 0, 2, byte(i + 1)}})
				}
				if path == "Store" || path == "CompressedStore" {
					for pb.Next() {
						if err := c.tryStoreMsg(name, r); err != nil {
							b.Error(err)
							return
						}
					}
					return
				}
				next := &cacheReply{r: r}
				if path != "Miss" {
					if err := c.Exec(b.Context(), qCtx, next); err != nil {
						b.Error(err)
						return
					}
				}
				for pb.Next() {
					qCtx.SetResponse(nil)
					if path == "Miss" {
						q.Question[0].Qclass++
						r.Question[0].Qclass = q.Question[0].Qclass
						r.Answer[0].Header().Class = q.Question[0].Qclass
					}
					if err := c.Exec(b.Context(), qCtx, next); err != nil || qCtx.R() == nil {
						b.Errorf("cache query failed: %v", err)
						return
					}
					if (qCtx.R() == r) != (path == "Miss") {
						b.Errorf("unexpected hit or miss on %s", path)
						return
					}
				}
			})
		})
	}
}
