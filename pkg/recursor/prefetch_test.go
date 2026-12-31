package recursor

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

func prefetchIdle(r *Resolver) bool {
	idle := true
	r.prefetching.Range(func(any, any) bool {
		idle = false
		return false
	})
	return idle
}

func TestPrefetch(t *testing.T) {
	e := newTestEnv(t)
	r := e.resolver(func(o *Opts) { o.Prefetch = true })
	resolve(t, r, query("www.example.com.", dns.TypeA, false))
	e.clock.Advance(200 * time.Second)
	e.net.reset()
	resolve(t, r, query("www.example.com.", dns.TypeA, false))
	if r.Stats().Prefetches != 0 {
		t.Fatal("prefetch started too early")
	}
	e.clock.Advance(80 * time.Second)
	resp := resolve(t, r, query("www.example.com.", dns.TypeA, false))
	if len(answerOf(resp, dns.TypeA)) != 1 {
		t.Fatalf("unexpected response %v", resp)
	}
	waitFor(t, "prefetch", func() bool { return r.Stats().Prefetches == 1 && prefetchIdle(r) })
	s := r.cache.getSet("www.example.com.", dns.TypeA, trustAnswer)
	if s == nil || r.cache.remaining(s.expire) < 250 {
		t.Fatal("entry was not refreshed in the background")
	}
}

func TestPrefetchDisabledByDefault(t *testing.T) {
	e := newTestEnv(t)
	r := e.resolver()
	resolve(t, r, query("www.example.com.", dns.TypeA, false))
	e.clock.Advance(290 * time.Second)
	resolve(t, r, query("www.example.com.", dns.TypeA, false))
	if r.Stats().Prefetches != 0 {
		t.Fatal("prefetch ran without being enabled")
	}
}

func TestPrefetchKey(t *testing.T) {
	e := newTestEnv(t)
	r := e.resolver(func(o *Opts) { o.PrefetchKey = true })
	resp := resolve(t, r, query("www.example.com.", dns.TypeA, true))
	if !resp.AuthenticatedData {
		t.Fatalf("expected a secure answer, got %v", resp)
	}
	lame := netip.MustParseAddr(addrLame)
	n := e.net.count(func(q fakeQuery) bool {
		return q.name == "example.com." && q.qtype == dns.TypeDNSKEY && q.addr != lame
	})
	if n != 1 {
		t.Fatalf("dnskey fetched %d times", n)
	}
}

func TestPrefetchReplacesNegative(t *testing.T) {
	for _, tc := range []struct {
		name   string
		ecs    bool
		nodata bool
	}{
		{"nx", false, false},
		{"ecs", true, false},
		{"nodata", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			const name = "mail.insecure.com."
			z := e.zones["insecure.com."]
			if tc.nodata {
				z.AddText(name + " 300 AAAA 2001:db8::1\n")
			}
			r := e.resolver(func(o *Opts) { o.Prefetch = true })
			q := query(name, dns.TypeA, false)
			if tc.ecs {
				q = ecsQuery(name, dns.TypeA)
			}
			resp := resolve(t, r, q)
			want := dns.RcodeNameError
			if tc.nodata {
				want = dns.RcodeSuccess
			}
			if len(resp.Answer) != 0 || resp.Rcode != want {
				t.Fatal(resp)
			}
			z.AddText(name + " 300 A 192.0.2.99\n")
			e.clock.Advance(280 * time.Second)
			resolve(t, r, q)
			waitFor(t, "prefetch", func() bool { return r.Stats().Prefetches == 1 && prefetchIdle(r) })
			e.net.reset()
			resp = resolve(t, r, q)
			if len(answerOf(resp, dns.TypeA)) != 1 || e.net.countTo(addrInsecure) != 0 || r.Stats().Prefetches != 1 {
				t.Fatalf("refresh did not replace the negative answer: %v", resp)
			}
		})
	}
}

func TestLatePrefetchPreservesRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv(t)
		r := e.resolver(func(o *Opts) { o.Prefetch = true })
		q := query("www.insecure.com.", dns.TypeA, false)
		resolve(t, r, q)
		release := make(chan struct{})
		var calls atomic.Int32
		e.net.server(addrInsecure).handler = func(q *dns.Msg) *dns.Msg {
			m := e.zones["insecure.com."].Answer(q)
			if calls.Add(1) == 1 {
				<-release
			} else {
				m.Answer = mustParseRRs("www.insecure.com. 300 A 192.0.2.98\n")
			}
			return m
		}
		e.clock.Advance(280 * time.Second)
		resolve(t, r, q)
		synctest.Wait()
		e.clock.Advance(21 * time.Second)
		fresh := resolve(t, r, q)
		close(release)
		synctest.Wait()
		after := resolve(t, r, q)
		for _, resp := range []*dns.Msg{fresh, after} {
			if len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "192.0.2.98" {
				t.Fatalf("lost fresh answer: %v", resp)
			}
		}
	})
}

func TestBogusPrefetchKeepsSecureAnswer(t *testing.T) {
	e := newTestEnv(t)
	r := e.resolver(func(o *Opts) { o.Prefetch = true })
	q := query("www.example.com.", dns.TypeA, true)
	resolve(t, r, q)
	e.net.server(addrExampleCom).tamper = true
	e.clock.Advance(280 * time.Second)
	resolve(t, r, q)
	waitFor(t, "prefetch", func() bool { return r.Stats().Prefetches == 1 && prefetchIdle(r) })
	if resp := resolve(t, r, q); !resp.AuthenticatedData || resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("lost validated data: %v", resp)
	}
}

func TestZeroTTLRefresh(t *testing.T) {
	e := newTestEnv(t)
	r := e.resolver(func(o *Opts) { o.Prefetch = true })
	const name = "mail.insecure.com."
	q := query(name, dns.TypeA, false)
	if initial := resolve(t, r, q); initial.Rcode != dns.RcodeNameError {
		t.Fatal(initial)
	}
	e.zones["insecure.com."].AddText(name + " 0 A 192.0.2.9\n")
	e.clock.Advance(280 * time.Second)
	resolve(t, r, q)
	waitFor(t, "refresh", func() bool { return r.Stats().Prefetches == 1 && prefetchIdle(r) })
	e.net.reset()
	for range 2 {
		resp := resolve(t, r, q)
		if len(answerOf(resp, dns.TypeA)) != 1 || resp.Answer[0].Header().Ttl != 0 {
			t.Fatalf("stale negative answer: %v", resp)
		}
	}
	if e.net.countTo(addrInsecure) != 2 || r.Stats().Prefetches != 1 {
		t.Fatal("cached zero TTL response")
	}
}

func TestPrefetchZeroTTLWildcardProof(t *testing.T) {
	e := newTestEnv(t)
	r := e.resolver(func(o *Opts) { o.Prefetch = true })
	const name = "x.wild.example.com."
	z := e.zones["example.com."]
	z.AddText(name + " 300 A 192.0.2.99\n")
	z.Resign()
	q := query(name, dns.TypeA, true)
	resolve(t, r, q)
	z.Remove(name, dns.TypeA)
	z.SOA().Minttl = 0
	z.Resign()
	e.clock.Advance(280 * time.Second)
	resolve(t, r, q)
	waitFor(t, "refresh", func() bool { return r.Stats().Prefetches == 1 && prefetchIdle(r) })
	resp := resolve(t, r, q)
	as := answerOf(resp, dns.TypeA)
	if !resp.AuthenticatedData || len(as) != 1 || as[0].(*dns.A).A.String() != "192.0.2.9" || as[0].Header().Ttl != 0 {
		t.Fatalf("expected uncached wildcard answer: %v", resp)
	}
}

func TestNegativeZeroTTLRefresh(t *testing.T) {
	e := newTestEnv(t)
	r := e.resolver(func(o *Opts) { o.Prefetch = true })
	q := query("www.insecure.com.", dns.TypeA, false)
	resolve(t, r, q)
	z := e.zones["insecure.com."]
	z.Remove("www.insecure.com.", dns.TypeA)
	e.net.server(addrInsecure).handler = func(q *dns.Msg) *dns.Msg {
		m := z.Answer(q)
		for _, rr := range m.Ns {
			if soa, ok := rr.(*dns.SOA); ok {
				soa.Minttl = 0
			}
		}
		return m
	}
	e.clock.Advance(280 * time.Second)
	resolve(t, r, q)
	waitFor(t, "refresh", func() bool { return r.Stats().Prefetches == 1 && prefetchIdle(r) })
	e.net.reset()
	for range 2 {
		resp := resolve(t, r, q)
		if len(resp.Answer) != 0 {
			t.Fatalf("stale positive answer: %v", resp)
		}
	}
	if e.net.countTo(addrInsecure) != 2 {
		t.Fatal("cached zero TTL negative response")
	}
}

func TestPrefetchReplacesAlias(t *testing.T) {
	e := newTestEnv(t)
	r := e.resolver(func(o *Opts) { o.Prefetch = true })
	const name = "www.insecure.com."
	z := e.zones["insecure.com."]
	q := query(name, dns.TypeA, false)
	resolve(t, r, q)
	z.Remove(name, dns.TypeA)
	z.AddText(name + " 300 CNAME ns.insecure.com.\n")
	e.clock.Advance(280 * time.Second)
	resolve(t, r, q)
	waitFor(t, "alias refresh", func() bool { return r.Stats().Prefetches == 1 && prefetchIdle(r) })
	if resp := resolve(t, r, q); !hasType(resp.Answer, dns.TypeCNAME) || !hasType(resp.Answer, dns.TypeA) {
		t.Fatalf("stale address: %v", resp)
	}
	z.Remove(name, dns.TypeCNAME)
	z.AddText(name + " 300 A 192.0.2.31\n")
	e.clock.Advance(280 * time.Second)
	resolve(t, r, q)
	waitFor(t, "address refresh", func() bool { return r.Stats().Prefetches == 2 && prefetchIdle(r) })
	if resp := resolve(t, r, q); len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "192.0.2.31" {
		t.Fatalf("address not refreshed: %v", resp)
	}
	if resp := resolve(t, r, query(name, dns.TypeCNAME, false)); resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("stale alias: %v", resp)
	}
}

func TestPrefetchInvalidatesOtherTypes(t *testing.T) {
	for _, alias := range []bool{true, false} {
		e := newTestEnv(t)
		r := e.resolver(func(o *Opts) { o.Prefetch = true })
		const name = "www.insecure.com."
		z := e.zones["insecure.com."]
		z.AddText(name + " 3600 AAAA 2001:db8::50\n" + name + " 3600 TXT old\n")
		q := query(name, dns.TypeA, false)
		resolve(t, r, q)
		for _, qt := range []uint16{dns.TypeAAAA, dns.TypeTXT} {
			resolve(t, r, query(name, qt, false))
			z.Remove(name, qt)
		}
		z.Remove(name, dns.TypeA)
		if alias {
			z.AddText(name + " 300 CNAME www.example.com.\n")
		} else {
			z.SOA().Minttl = 5
		}
		e.clock.Advance(280 * time.Second)
		resolve(t, r, q)
		waitFor(t, "refresh", func() bool { return r.Stats().Prefetches == 1 && prefetchIdle(r) })
		if !alias {
			if resp := resolve(t, r, q); resp.Rcode != dns.RcodeNameError {
				t.Fatal(resp)
			}
			e.clock.Advance(6 * time.Second)
		}
		for _, qt := range []uint16{dns.TypeAAAA, dns.TypeTXT} {
			resp := resolve(t, r, query(name, qt, false))
			if alias && !hasType(resp.Answer, dns.TypeCNAME) || !alias && resp.Rcode != dns.RcodeNameError {
				t.Errorf("stale %s after refresh: %v", dns.TypeToString[qt], resp)
			}
		}
	}
}

func TestPrefetchReplacesAddressWithDNAME(t *testing.T) {
	e := newTestEnv(t)
	r := e.resolver(func(o *Opts) { o.Prefetch = true })
	const name = "www.dn.insecure.com."
	z := e.zones["insecure.com."]
	z.AddText(name + " 300 A 192.0.2.31\n")
	q := query(name, dns.TypeA, false)
	resolve(t, r, q)
	z.Remove(name, dns.TypeA)
	z.AddText("dn.insecure.com. 300 DNAME example.org.\n")
	e.clock.Advance(280 * time.Second)
	resolve(t, r, q)
	waitFor(t, "dname refresh", func() bool { return r.Stats().Prefetches == 1 && prefetchIdle(r) })
	if resp := resolve(t, r, q); !hasType(resp.Answer, dns.TypeDNAME) || !hasType(resp.Answer, dns.TypeCNAME) {
		t.Fatalf("stale address: %v", resp)
	}
}

func TestPrefetchDropsReusedDenialProof(t *testing.T) {
	e := newTestEnv(t)
	r := e.resolver(func(o *Opts) { o.Prefetch = true })
	const name = "other.example.com."
	q := query(name, dns.TypeAAAA, true)
	expectSecureNegative(t, resolve(t, r, q), dns.RcodeSuccess)
	expectSecureNegative(t, resolve(t, r, query("p.example.com.", dns.TypeA, true)), dns.RcodeNameError)
	z := e.zones["example.com."]
	z.AddText(name + " 5 AAAA 2001:db8::5\n")
	z.Resign()
	e.clock.Advance(280 * time.Second)
	resolve(t, r, q)
	waitFor(t, "refresh", func() bool { return r.Stats().Prefetches == 1 && prefetchIdle(r) })
	for range 2 {
		resp := resolve(t, r, q)
		if !resp.AuthenticatedData || !hasType(resp.Answer, dns.TypeAAAA) {
			t.Fatalf("stale denial after refresh: %v", resp)
		}
		e.clock.Advance(6 * time.Second)
	}
}

func TestZeroTTLRefreshDropsDenialProof(t *testing.T) {
	checkRefreshDropsDenialProof(t, "0")
}

func TestShortTTLRefreshDropsDenialProof(t *testing.T) {
	checkRefreshDropsDenialProof(t, "5")
}

func checkRefreshDropsDenialProof(t *testing.T, ttl string) {
	t.Helper()
	e := newTestEnv(t)
	r := e.resolver(func(o *Opts) { o.Prefetch = true })
	const name = "mail.example.com."
	q := query(name, dns.TypeA, true)
	expectSecureNegative(t, resolve(t, r, q), dns.RcodeNameError)
	z := e.zones["example.com."]
	z.AddText(name + " " + ttl + " A 192.0.2.99\n")
	z.Resign()
	e.clock.Advance(280 * time.Second)
	resolve(t, r, q)
	waitFor(t, "refresh", func() bool { return r.Stats().Prefetches == 1 && prefetchIdle(r) })
	e.clock.Advance(6 * time.Second)
	if r.synthNegative(name, dns.TypeA) != nil {
		t.Fatal("stale denial proof still usable")
	}
	if resp := resolve(t, r, q); !resp.AuthenticatedData || len(answerOf(resp, dns.TypeA)) != 1 {
		t.Fatal(resp)
	}
}
