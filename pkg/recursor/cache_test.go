package recursor

import (
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

func TestCacheBackgroundCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, err := New(Opts{exchanger: newFakeNet()})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		c := r.cache
		now := time.Now()
		for _, name := range []string{"expired.", "live."} {
			end := now.Add(time.Hour)
			if name == "expired." {
				end = now.Add(time.Second)
			}
			s := &rrset{name: name, rtype: dns.TypeNS, trust: trustAuthority, expire: end}
			c.putSet(s)
			c.putParent(s)
			c.putNeg(&negative{name: name, qtype: dns.TypeA, expire: end})
			c.putNeg(&negative{name: name, rcode: dns.RcodeNameError, expire: end})
			c.putKeys(name, &zoneSec{zone: name, expire: end})
		}
		c.putBogus("expired.", dns.TypeA, 1)
		synctest.Wait()
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if c.sets.Len() != 1 || c.parent.Len() != 1 || c.negs.Len() != 2 || c.keys.Len() != 1 || c.bogus.Len() != 0 {
			t.Fatalf("unexpected sizes: %d %d %d %d %d", c.sets.Len(), c.parent.Len(), c.negs.Len(), c.keys.Len(), c.bogus.Len())
		}
		if c.getSet("live.", dns.TypeNS, trustGlue) == nil || c.getParent("live.", dns.TypeNS) == nil ||
			c.getNX("live.") == nil || c.getKeys("live.") == nil {
			t.Fatal("live entry removed")
		}
	})
}

func TestCacheCleanupRefresh(t *testing.T) {
	now := time.Now()
	c := newCache(defaultCacheSize, func() time.Time { return now })
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 10 {
			for i := range cacheShards {
				c.cleanShard(i)
			}
		}
	})
	for i := range 1000 {
		name := fmt.Sprintf("%d.example.", i)
		c.putSet(&rrset{name: name, rtype: dns.TypeA, expire: now})
		c.putSet(&rrset{name: name, rtype: dns.TypeA, expire: now.Add(time.Hour)})
	}
	wg.Wait()
	if c.sets.Len() != 1000 {
		t.Fatalf("lost refreshed records: %d", c.sets.Len())
	}
}

func TestCacheLookupAfterCleanup(t *testing.T) {
	e := newTestEnv(t)
	r := e.resolver()
	c := r.cache
	const name = "www.example.com."
	expire := c.now().Add(time.Hour)
	s := &rrset{name: name, rtype: dns.TypeA, trust: trustAnswer, expire: expire, ecsOK: true}
	nodata := &negative{name: name, qtype: dns.TypeA, expire: expire}
	nx := &negative{name: name, rcode: dns.RcodeNameError, expire: expire}
	c.putSet(s)
	c.putNeg(nodata)
	c.putNeg(nx)
	if res := r.fromCache(name, dns.TypeA, false); res == nil || res.neg != nx {
		t.Fatal("NXDOMAIN did not take precedence")
	}
	c.putNeg(&negative{name: name, rcode: dns.RcodeNameError, expire: c.now()})
	for i := range cacheShards {
		c.cleanShard(i)
	}
	if res := r.fromCache(name, dns.TypeA, false); res == nil || res.neg != nodata {
		t.Fatal("lost NODATA after NXDOMAIN expired")
	}
	if res := r.fromCache(name, dns.TypeA, true); res == nil || len(res.sets) != 1 || res.sets[0] != s {
		t.Fatal("used an ineligible negative entry for ECS")
	}
	c.delNeg(nodata)
	s.setStatus(secBogus, dns.ExtendedErrorCodeDNSBogus)
	expectBogus(t, resolve(t, r, query(name, dns.TypeA, true)), dns.ExtendedErrorCodeDNSBogus)
	if c.getSet(name, dns.TypeA, trustAnswer) != nil || r.Stats().UpstreamQueries != 0 {
		t.Fatal("cached bogus record was not purged locally")
	}
}

func TestNSECCleanup(t *testing.T) {
	now := time.Now()
	c := newCache(defaultCacheSize, func() time.Time { return now })
	add := func(name string, end time.Time) {
		n := &dns.NSEC{Hdr: dns.RR_Header{Name: name}, NextDomain: "z.example."}
		c.addNSECs("example.", &rrset{expire: end}, []*rrset{{rrs: []dns.RR{n}, expire: end}})
	}
	clean := func() {
		for i := range cacheShards {
			c.cleanShard(i)
		}
	}
	add("a.example.", now.Add(time.Hour))
	add("b.example.", now)
	z := c.nsecZoneFor("b.example.")
	hasProof := func(name string) bool {
		n, s := z.prev(name, now)
		return n != nil && s != nil
	}
	z.mu.Lock()
	clean()
	z.mu.Unlock()
	if z.entries[1].set == nil {
		t.Fatal("busy zone was modified")
	}
	clean()
	if z.entries[1].set != nil || hasProof("c.example.") || !hasProof("a.example.") {
		t.Fatal("cleanup changed the NSEC proof boundary")
	}
	add("b.example.", now.Add(time.Minute))
	if !hasProof("b.example.") {
		t.Fatal("refreshed proof unavailable")
	}
	now = now.Add(time.Hour)
	clean()
	if z.soa != nil || z.entries[0].set != nil || z.entries[1].set != nil || c.nsecZoneFor("b.example.") != z {
		t.Fatal("expired zone data retained or zone boundary lost")
	}
	add("a.example.", now.Add(time.Minute))
	if hasProof("c.example.") {
		t.Fatal("expired boundary lost after a partial refresh")
	}
}

func TestNSECCompactionClearsReferences(t *testing.T) {
	now := time.Now()
	z := &nsecZone{}
	for i := range maxNSECPerZone {
		end := now
		if i == 0 {
			end = now.Add(time.Hour)
		}
		n := &dns.NSEC{Hdr: dns.RR_Header{Name: fmt.Sprintf("%04d.example.", i)}}
		z.insert(nsecEntry{name: n.Hdr.Name, set: &rrset{expire: end, rrs: []dns.RR{n}}}, now)
	}
	z.tryClean(now)
	tail := z.entries[2:]
	n := &dns.NSEC{Hdr: dns.RR_Header{Name: "z.example."}}
	z.insert(nsecEntry{name: n.Hdr.Name, set: &rrset{expire: now.Add(time.Hour), rrs: []dns.RR{n}}}, now)
	if got, _ := z.prev("z.example.", now); len(z.entries) != 2 || got != n {
		t.Fatal("live proofs lost during compaction")
	}
	for _, e := range tail {
		if e.name != "" || e.set != nil {
			t.Fatal("expired proof retained beyond slice length")
		}
	}
}

func TestNSECExpiryAndRefresh(t *testing.T) {
	e := newTestEnv(t)
	r := e.resolver()
	const name = "www.example.com."
	expectSecureNegative(t, resolve(t, r, query(name, dns.TypeTXT, true)), dns.RcodeSuccess)
	e.net.reset()
	e.clock.Advance(299 * time.Second)
	for i := range cacheShards {
		r.cache.cleanShard(i)
	}
	expectSecureNegative(t, resolve(t, r, query(name, dns.TypeMX, true)), dns.RcodeSuccess)
	if len(e.net.queries()) != 0 {
		t.Fatal("live NSEC proof discarded")
	}
	e.clock.Advance(time.Second)
	for i := range cacheShards {
		r.cache.cleanShard(i)
	}
	expectSecureNegative(t, resolve(t, r, query(name, dns.TypeMX, true)), dns.RcodeSuccess)
	if len(e.net.queries()) == 0 {
		t.Fatal("expired NSEC proof reused")
	}
	e.net.reset()
	expectSecureNegative(t, resolve(t, r, query(name, dns.TypeTXT, true)), dns.RcodeSuccess)
	if len(e.net.queries()) != 0 {
		t.Fatal("refreshed NSEC proof unavailable")
	}
}

func TestExpiredLookupPreservesRefresh(t *testing.T) {
	now := time.Now()
	entered := make(chan struct{})
	resume := make(chan struct{})
	c := newCache(1024, func() time.Time {
		select {
		case <-entered:
		default:
			close(entered)
			<-resume
		}
		return now
	})
	const name = "www.example.net."
	c.putSet(&rrset{name: name, rtype: dns.TypeA, expire: now, trust: trustAnswer})
	done := make(chan struct{})
	go func() { c.getSet(name, dns.TypeA, trustAnswer); close(done) }()
	<-entered
	fresh := &rrset{name: name, rtype: dns.TypeA, expire: now.Add(time.Hour), trust: trustAnswer}
	c.putSet(fresh)
	close(resume)
	<-done
	if c.getSet(name, dns.TypeA, trustAnswer) != fresh {
		t.Fatal("expired lookup removed the replacement")
	}
}

func TestAnswerPreservedOverGlue(t *testing.T) {
	now := time.Now()
	c := newCache(1024, func() time.Time { return now })
	const name = "ns.example.org."
	answer := &rrset{name: name, rtype: dns.TypeA, trust: trustAnswer, expire: now.Add(time.Minute)}
	glue := &rrset{name: name, rtype: dns.TypeA, trust: trustGlue, expire: now.Add(time.Hour)}
	c.putSet(answer)
	c.putSet(glue)
	if c.getSet(name, dns.TypeA, trustAnswer) != answer {
		t.Fatal("glue replaced live answer")
	}
	now = now.Add(time.Minute)
	c.putSet(glue)
	if c.getSet(name, dns.TypeA, trustGlue) != glue {
		t.Fatal("expired answer prevented glue refresh")
	}
}

func TestCNAMEReplacesOtherTypes(t *testing.T) {
	e := newTestEnv(t)
	r := e.resolver()
	const name = "www.insecure.com."
	z := e.zones["insecure.com."]
	resolve(t, r, query(name, dns.TypeA, false))
	resolve(t, r, query(name, dns.TypeAAAA, false))
	z.Remove(name, dns.TypeA)
	z.AddText(name + " 300 CNAME www.example.com.\n")
	resolve(t, r, query(name, dns.TypeCNAME, false))
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
		resp := resolve(t, r, query(name, qt, false))
		if !hasType(resp.Answer, dns.TypeCNAME) || !hasType(resp.Answer, qt) {
			t.Errorf("stale %s after alias change: %v", dns.TypeToString[qt], resp)
		}
	}
}

func TestTransientFailureCache(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv(t)
		r := e.resolver()
		resolve(t, r, query("www.insecure.com.", dns.TypeA, false))
		const name = "test.insecure.com."
		q := query(name, dns.TypeA, false)
		s := e.net.server(addrInsecure)
		s.timeout = true
		e.net.reset()
		for range 3 {
			if err := resolveErr(r, q); err == nil {
				t.Fatal("expected failure")
			}
		}
		if n := e.net.countTo(addrInsecure); n != 1 {
			t.Fatalf("attempts: %d", n)
		}
		s.timeout = false
		s.handler = func(*dns.Msg) *dns.Msg { return nil }
		cd := q.Copy()
		cd.CheckingDisabled = true
		for _, other := range []*dns.Msg{cd, ecsQuery(name, dns.TypeA), query(name, dns.TypeAAAA, false)} {
			for range 2 {
				if err := resolveErr(r, other); err == nil {
					t.Fatal("expected server failure")
				}
			}
		}
		if n := e.net.countTo(addrInsecure); n != 4 {
			t.Fatalf("incorrect failure isolation: %d", n)
		}
		s.handler = nil
		e.clock.Advance(time.Second)
		if err := resolveErr(r, q); err == nil {
			t.Fatal("failure expired too early")
		}
		e.clock.Advance(time.Second)
		resolve(t, r, q)
		if n := e.net.countTo(addrInsecure); n != 5 {
			t.Fatalf("failed to refresh: %d", n)
		}
	})
}

func TestTransientFailureDoesNotHideSuccess(t *testing.T) {
	e := newTestEnv(t)
	r := e.resolver()
	const name = "www.insecure.com."
	s := e.net.server(addrInsecure)
	s.handler = func(*dns.Msg) *dns.Msg { return nil }
	q := query(name, dns.TypeA, false)
	if err := resolveErr(r, q); err == nil {
		t.Fatal("expected failure")
	}
	s.handler = nil
	resolve(t, r, ecsQuery(name, dns.TypeA))
	e.net.reset()
	if len(resolve(t, r, q).Answer) == 0 || len(e.net.queries()) != 0 {
		t.Fatal("failure hid a cached answer")
	}
}

func TestCacheByteBudget(t *testing.T) {
	e := newTestEnv(t)
	const limit = 8192
	r := e.resolver(func(o *Opts) { o.CacheMaxBytes = limit })
	c := r.cache
	end := r.now().Add(time.Hour)
	for i := range 256 {
		name := fmt.Sprintf("www%d.example.", i)
		s := &rrset{name: name, rtype: dns.TypeTXT, trust: trustAnswer, expire: end, rrs: mustParseRRs(name + " 300 TXT text\n")}
		c.putSet(s)
		c.putParent(s)
		c.putBogus(name, dns.TypeA, 1)
		c.putNeg(&negative{name: name, qtype: dns.TypeAAAA, expire: end})
		c.putKeys(name, &zoneSec{zone: name, expire: end})
		if n := r.Stats().CacheBytes; n <= 0 || n > limit {
			t.Fatalf("cache size %d", n)
		}
	}
	if r.Stats().CacheEvictions == 0 {
		t.Fatal("did not evict at byte limit")
	}
	e.clock.Advance(2 * time.Hour)
	for i := range cacheShards {
		c.cleanShard(i)
	}
	if n := r.Stats().CacheBytes; n != 0 {
		t.Fatalf("cache retained %d bytes", n)
	}
}

func TestCacheSharedBytes(t *testing.T) {
	e := newTestEnv(t)
	r := e.resolver()
	c := r.cache
	const name = "ns.example."
	s := &rrset{name: name, rtype: dns.TypeA, trust: trustAnswer, expire: r.now().Add(time.Hour), rrs: mustParseRRs(name + " 300 A 192.0.2.1\n")}
	c.putSet(s)
	first := r.Stats().CacheBytes
	c.putParent(s)
	if n := r.Stats().CacheBytes; n <= first || n >= first*2 {
		t.Fatalf("shared set counted incorrectly: %d => %d", first, n)
	}
	c.delSet(name, dns.TypeA)
	for range 10 {
		c.putParent(s)
	}
	if n := r.Stats().CacheBytes; n != first {
		t.Fatalf("replacement changed accounting: %d => %d", first, n)
	}
	c.parent.Del(setKey(name, dns.TypeA))
	if r.Stats().CacheBytes != 0 {
		t.Fatal("last reference was not released")
	}
}

func TestCacheDNSSECBytes(t *testing.T) {
	e := newTestEnv(t)
	r := e.resolver()
	q := query("www.example.com.", dns.TypeTXT, true)
	expectSecureNegative(t, resolve(t, r, q), dns.RcodeSuccess)
	c := r.cache
	if r.Stats().CacheBytes <= 0 || c.nsecs.Len() == 0 {
		t.Fatal("missing cached NSEC data")
	}
	e.clock.Advance(25 * time.Hour)
	for i := range cacheShards {
		c.cleanShard(i)
	}
	if r.Stats().CacheBytes <= 0 {
		t.Fatal("lost NSEC boundaries")
	}
	c.nsecs.Clean(func(string, *nsecZone) bool { return true })
	if n := r.Stats().CacheBytes; n != 0 {
		t.Fatalf("retained %d bytes", n)
	}
}

func TestOversizedAnswerKeepsSmallEntries(t *testing.T) {
	e := newTestEnv(t)
	r := e.resolver(func(o *Opts) { o.CacheMaxBytes = 2048 })
	c := r.cache
	small := &rrset{name: "small.example.", rtype: dns.TypeA, trust: trustAnswer, expire: r.now().Add(time.Hour), rrs: mustParseRRs("small.example. 300 A 192.0.2.2\n")}
	c.putSet(small)
	large := &rrset{name: "large.example.", rtype: dns.TypeTXT, trust: trustAnswer, expire: small.expire}
	for i := range 100 {
		large.rrs = append(large.rrs, &dns.TXT{Hdr: dns.RR_Header{Name: large.name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}, Txt: []string{fmt.Sprint(i)}})
	}
	for range 5 {
		c.putSet(large)
	}
	if c.getSet(small.name, small.rtype, trustAnswer) != small || c.getSet(large.name, large.rtype, trustAnswer) != nil || r.Stats().CacheSize != 1 {
		t.Fatalf("oversized entry displaced small entry: %+v", r.Stats())
	}
}
