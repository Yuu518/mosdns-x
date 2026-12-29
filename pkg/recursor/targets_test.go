package recursor

import (
	"context"
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

func TestNSOtherFamilyAfterFailure(t *testing.T) {
	for _, cached := range []uint16{dns.TypeA, dns.TypeAAAA} {
		t.Run(dns.TypeToString[cached], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := newTestEnv(t)
				const v4, v6 = "10.0.5.11", "2001:db8::5"
				z := e.zones["example.org."]
				z.AddText(zoneText("dual.example.org. 300 A "+v4, "dual.example.org. 300 AAAA "+v6))
				z.Resign()
				com := e.zones["com."]
				com.Remove("noglue.com.", dns.TypeNS)
				com.AddText("noglue.com. 3600 NS dual.example.org.\n")
				com.Resign()
				bad, good := v4, v6
				if cached == dns.TypeAAAA {
					bad, good = good, bad
				}
				e.net.add(bad, &fakeServer{timeout: true})
				e.net.add(good, e.net.server(addrExampleOrg))
				r := e.resolver(func(o *Opts) { o.NoIPv6 = false })
				resolve(t, r, query("dual.example.org.", cached, false))
				e.net.reset()
				resp := resolve(t, r, query("www.noglue.com.", dns.TypeA, false))
				stats := r.Stats()
				if stats.IPv4Fallbacks+stats.IPv6Fallbacks != 1 || (stats.IPv6Fallbacks == 1) != (cached == dns.TypeA) || stats.UpstreamRetries == 0 {
					t.Fatalf("unexpected fallback counters: %+v", stats)
				}
				if len(answerOf(resp, dns.TypeA)) != 1 || e.net.countTo(bad) != 1 || e.net.countTo(good) != 1 {
					t.Fatalf("unexpected family fallback: %v", e.net.queries())
				}
			})
		})
	}
}

type slowAAAA struct {
	*fakeNet
}

func (n slowAAAA) exchange(ctx context.Context, addr netip.Addr, q *dns.Msg, p proto) (*dns.Msg, error) {
	if x := q.Question[0]; x.Name == "ns.example.org." && x.Qtype == dns.TypeAAAA {
		select {
		case <-time.After(250 * time.Millisecond):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return n.fakeNet.exchange(ctx, addr, q, p)
}

func TestFirstAvailableNSAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv(t)
		r := e.resolver(func(o *Opts) {
			o.NoIPv6 = false
			o.exchanger = slowAAAA{e.net}
		})
		start := time.Now()
		resp := resolve(t, r, query("www.noglue.com.", dns.TypeA, false))
		if len(answerOf(resp, dns.TypeA)) != 1 || time.Since(start) >= 250*time.Millisecond {
			t.Fatalf("delayed by slow address lookup: %v", time.Since(start))
		}
	})
}

func TestLateNSAddressAfterFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv(t)
		const v6 = "2001:db8::5"
		z := e.zones["example.org."]
		z.AddText("ns.example.org. 300 AAAA " + v6 + "\n")
		z.Resign()
		s := e.net.server(addrExampleOrg)
		e.net.add(v6, s)
		e.net.add(addrExampleOrg, &fakeServer{handler: func(q *dns.Msg) *dns.Msg {
			if q.Question[0].Name == "www.noglue.com." {
				return nil
			}
			return z.Answer(q)
		}})
		r := e.resolver(func(o *Opts) {
			o.NoIPv6 = false
			o.exchanger = slowAAAA{e.net}
		})
		resp := resolve(t, r, query("www.noglue.com.", dns.TypeA, false))
		if len(answerOf(resp, dns.TypeA)) != 1 || e.net.countTo(v6) != 1 {
			t.Fatalf("missing delayed address: %v", e.net.queries())
		}
	})
}

type slowFirst struct {
	*fakeNet
	calls atomic.Int32
}

func (n *slowFirst) exchange(ctx context.Context, addr netip.Addr, q *dns.Msg, p proto) (*dns.Msg, error) {
	if q.Question[0].Name == "www.example.com." && n.calls.Add(1) == 1 {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return n.fakeNet.exchange(ctx, addr, q, p)
}

func TestSlowAuthorityRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv(t)
		e.net.add(addrLame, e.net.server(addrExampleCom))
		ex := &slowFirst{fakeNet: e.net}
		r := e.resolver(func(o *Opts) { o.exchanger = ex })
		start := time.Now()
		resp := resolve(t, r, query("www.example.com.", dns.TypeA, true))
		elapsed := time.Since(start)
		if stats := r.Stats(); stats.HedgedQueries != 1 || stats.UpstreamTimeouts != 0 || stats.UpstreamRetries != 1 {
			t.Fatalf("unexpected retry counters: %+v", stats)
		}
		if !resp.AuthenticatedData || ex.calls.Load() != 2 || elapsed <= 0 || elapsed >= 500*time.Millisecond {
			t.Fatalf("unexpected retry: elapsed=%v sends=%d AD=%t", elapsed, ex.calls.Load(), resp.AuthenticatedData)
		}
	})
}

func TestNoExtraAuthorityOnCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv(t)
		e.net.add(addrLame, e.net.server(addrExampleCom))
		ex := &slowFirst{fakeNet: e.net}
		r := e.resolver(func(o *Opts) { o.exchanger = ex })
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		if _, err := r.Resolve(ctx, query("www.example.com.", dns.TypeA, true)); err != context.DeadlineExceeded {
			t.Fatalf("unexpected error: %v", err)
		}
		synctest.Wait()
		time.Sleep(time.Second)
		stats := r.Stats()
		if ex.calls.Load() != 1 || stats.HedgedQueries != 0 || stats.UpstreamTimeouts != 0 {
			t.Fatalf("canceled query retried or timed out upstream: %+v", stats)
		}
	})
}

func TestCoalesceNSAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv(t)
		z := e.zones["example.org."]
		z.AddText("dual.example.org. 300 A " + addrExampleOrg + "\n")
		z.Resign()
		com := e.zones["com."]
		com.Remove("noglue.com.", dns.TypeNS)
		com.AddText("noglue.com. 3600 NS dual.example.org.\n")
		com.Resign()
		for i := range 8 {
			e.zones["noglue.com."].AddText(fmt.Sprintf("host%d.noglue.com. 300 A 192.0.2.2\n", i))
		}
		r := e.resolver()
		resolve(t, r, query("www.example.org.", dns.TypeA, false))
		resolve(t, r, query("www.insecure.com.", dns.TypeA, false))
		e.net.server(addrExampleOrg).delay = 80 * time.Millisecond
		e.net.reset()
		done := make(chan bool, 8)
		for i := range 8 {
			go func() {
				resp, err := r.Resolve(t.Context(), query(fmt.Sprintf("host%d.noglue.com.", i), dns.TypeA, false))
				done <- err == nil && len(answerOf(resp, dns.TypeA)) == 1
			}()
		}
		for range 8 {
			if !<-done {
				t.Fatal("failed to answer")
			}
		}
		if n := e.net.count(func(f fakeQuery) bool { return f.name == "dual.example.org." && f.qtype == dns.TypeA }); n != 1 {
			t.Fatalf("sent %d address queries", n)
		}
	})
}

func TestSharedDNSSECQueries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv(t)
		z := e.zones["example.org."]
		for i := range 6 {
			z.AddText(fmt.Sprintf("child%d.example.org. 300 A 192.0.2.55\n", i))
		}
		z.Resign()
		r := e.resolver()
		warm := query("www.example.org.", dns.TypeA, false)
		warm.CheckingDisabled = true
		resolve(t, r, warm)
		r.cache.delSet("example.org.", dns.TypeDS)
		e.net.server(addrOrg).delay = 50 * time.Millisecond
		e.net.server(addrExampleOrg).delay = 50 * time.Millisecond
		e.net.reset()
		done := make(chan bool, 6)
		for i := range cap(done) {
			go func() {
				resp, err := r.Resolve(t.Context(), query(fmt.Sprintf("child%d.example.org.", i), dns.TypeA, true))
				done <- err == nil && resp.AuthenticatedData && len(answerOf(resp, dns.TypeA)) == 1
			}()
		}
		for range cap(done) {
			if !<-done {
				t.Fatal("invalid signed response")
			}
		}
		for _, qt := range []uint16{dns.TypeDS, dns.TypeDNSKEY} {
			if n := e.net.count(func(q fakeQuery) bool { return q.qtype == qt && q.name == "example.org." }); n != 1 {
				t.Fatalf("sent %d %s queries", n, dns.TypeToString[qt])
			}
		}
		if r.Stats().CoalescedExchanges < 10 {
			t.Fatalf("expected 10 or more joins: %+v", r.Stats())
		}
	})
}
