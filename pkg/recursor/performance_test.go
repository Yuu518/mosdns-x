package recursor

import (
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func BenchmarkRecursiveHit(b *testing.B) {
	for _, count := range []int{1, 16} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			r, err := New(Opts{DisableDNSSEC: true, exchanger: newFakeNet()})
			if err != nil {
				b.Fatal(err)
			}
			defer r.Close()
			var workers atomic.Uint32
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				name := fmt.Sprintf("www%d.example.org.", workers.Add(1))
				q := query(name, dns.TypeA, false)
				s := &rrset{name: name, rtype: dns.TypeA, trust: trustAnswer, expire: time.Now().Add(time.Hour)}
				for i := range count {
					s.rrs = append(s.rrs, &dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 600}, A: net.IP{192, 0, 2, byte(i + 1)}})
				}
				r.cache.putSet(s)
				for pb.Next() {
					resp, err := r.Resolve(b.Context(), q)
					if err != nil || len(resp.Answer) != count {
						b.Errorf("resolve failed: %v", err)
						return
					}
				}
			})
		})
	}
}
