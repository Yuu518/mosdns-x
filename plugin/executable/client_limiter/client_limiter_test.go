package client_limiter

import (
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"

	"github.com/pmkol/mosdns-x/pkg/query_context"
)

func TestLimiterWindowAndClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, err := NewLimiter(nil, &Args{MaxQPS: 1, V4Mask: 24})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		check := func(ip string, refused bool) {
			t.Helper()
			meta := query_context.NewRequestMeta(netip.MustParseAddr(ip))
			qCtx := query_context.NewContext(new(dns.Msg).SetQuestion("example.com.", dns.TypeA), meta)
			if err := l.Exec(t.Context(), qCtx, nil); err != nil {
				t.Fatal(err)
			}
			r := qCtx.R()
			if (r != nil) != refused || r != nil && r.Rcode != dns.RcodeRefused {
				t.Fatalf("unexpected response for %s: %v", ip, r)
			}
		}
		check("192.0.2.1", false)
		check("192.0.2.2", true)
		check("192.0.3.1", false)
		time.Sleep(time.Second + time.Nanosecond)
		check("192.0.2.2", false)
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
	})
}
