package reverselookup

import (
	"net"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"

	"github.com/pmkol/mosdns-x/pkg/cache/mem_cache"
)

func TestReverseLookupExpiration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &reverseLookup{
			args: &Args{TTL: 2, HandlePTR: true},
			c:    mem_cache.NewMemCache(1024, time.Minute),
		}
		defer p.Close()
		q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
		r := new(dns.Msg).SetReply(q)
		r.Answer = []dns.RR{
			&dns.A{Hdr: dns.RR_Header{Name: "alias.example.", Ttl: 300}, A: net.IPv4(192, 0, 2, 1)},
			&dns.AAAA{Hdr: dns.RR_Header{Name: "alias.example.", Ttl: 1}, AAAA: net.ParseIP("2001:db8::1")},
		}
		p.saveIPs(q, r)
		if r.Answer[0].Header().Ttl != 300 || r.Answer[1].Header().Ttl != 1 {
			t.Errorf("response TTL changed: %v", r.Answer)
		}
		check := func(ip, want string) {
			t.Helper()
			w := httptest.NewRecorder()
			p.ServeHTTP(w, httptest.NewRequest("GET", "/?ip="+ip, nil))
			if got := w.Body.String(); got != want {
				t.Errorf("HTTP lookup of %s returned %q, want %q", ip, got, want)
			}
			name, err := dns.ReverseAddr(ip)
			if err != nil {
				t.Fatal(err)
			}
			ptr := p.handlePTRQuery(new(dns.Msg).SetQuestion(name, dns.TypePTR))
			if want == "" {
				if ptr != nil {
					t.Errorf("expired PTR returned: %v", ptr)
				}
			} else if ptr == nil || ptr.Answer[0].(*dns.PTR).Ptr != want {
				t.Errorf("unexpected PTR response: %v", ptr)
			}
		}
		time.Sleep(2*time.Second - time.Nanosecond)
		check("192.0.2.1", "example.com.")
		check("2001:db8::1", "example.com.")
		time.Sleep(time.Nanosecond)
		check("192.0.2.1", "")
		check("2001:db8::1", "")
	})
}
