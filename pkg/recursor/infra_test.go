package recursor

import (
	"fmt"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

func TestInfraCapabilityExpiry(t *testing.T) {
	e := newTestEnv(t)
	r := e.resolver()
	server := e.net.server(addrInsecure)
	server.formerrECS = true
	resolve(t, r, ecsQuery("www.insecure.com.", dns.TypeA))
	server.formerrECS = false
	e.clock.Advance(16 * time.Minute)
	e.net.reset()
	resolve(t, r, ecsQuery("www.insecure.com.", dns.TypeA))
	if e.net.count(func(q fakeQuery) bool { return q.name == "www.insecure.com." && q.ecs }) != 1 {
		t.Fatal("did not recheck ECS support")
	}
}

func TestInfraZoneLimit(t *testing.T) {
	clock := &fakeClock{now: time.Now()}
	in := newInfra(clock.Now)
	a := netip.MustParseAddr("192.0.2.1")
	for i := range 1000 {
		zone := fmt.Sprintf("z%d.example.", i)
		in.markLame(a, zone)
		in.setNoECS(a, zone)
		in.failure(a, zone, dns.TypeA, minTimeout, true)
	}
	if s := in.get(a); len(s.noECSUntil) > maxEDNSZones || len(s.retries) > maxRetryEntries {
		t.Fatal("unbounded capability or retry entries")
	}
	if n := len(in.get(a).lame); n > 64 {
		t.Fatalf("unbounded lame entries: %d", n)
	}
	clock.Advance(16 * time.Minute)
	in.markLame(a, "new.example.")
	if s := in.get(a); len(s.noECSUntil) > 0 || len(s.retries) > 0 {
		t.Fatal("expired capability or retry entries retained")
	}
	if n := len(in.get(a).lame); n != 1 {
		t.Fatalf("retained expired lame entries: %d", n)
	}
}

func TestIndependentTypeBackoff(t *testing.T) {
	synctest.Test(t, checkIndependentTypeBackoff)
}

func checkIndependentTypeBackoff(t *testing.T) {
	e := newTestEnv(t)
	r := e.resolver()
	s := e.net.server(addrInsecure)
	resolve(t, r, query("www.insecure.com.", dns.TypeA, false))
	for i := range backoffAfterFails {
		s.timeout = true
		if err := resolveErr(r, query(fmt.Sprintf("slow%d.insecure.com.", i), dns.TypeAAAA, false)); err == nil {
			t.Fatal("expected timeout")
		}
		s.timeout = false
		resolve(t, r, query(fmt.Sprintf("a%d.insecure.com.", i), dns.TypeA, false))
	}
	e.net.reset()
	if err := resolveErr(r, query("www.insecure.com.", dns.TypeAAAA, false)); err == nil || e.net.countTo(addrInsecure) != 0 {
		t.Fatal("A success cleared AAAA backoff")
	}
	resolve(t, r, query("other.insecure.com.", dns.TypeA, false))
	if e.net.countTo(addrInsecure) != 1 {
		t.Fatal("A was backed off")
	}
	e.clock.Advance(backoffDuration)
	resolve(t, r, query("www.insecure.com.", dns.TypeAAAA, false))
	if e.net.countTo(addrInsecure) != 2 {
		t.Fatal("did not retry after backoff")
	}
}

func TestLateTimeoutDoesNotReduceRTO(t *testing.T) {
	in := newInfra(time.Now)
	addr := netip.MustParseAddr("192.0.2.1")
	in.success(addr, "example.", dns.TypeA, 10*time.Millisecond)
	first := in.timeout(addr, "example.", dns.TypeA)
	in.failure(addr, "example.", dns.TypeA, first, true)
	in.failure(addr, "example.", dns.TypeA, in.timeout(addr, "example.", dns.TypeA), true)
	before := in.timeout(addr, "example.", dns.TypeA)
	in.failure(addr, "example.", dns.TypeA, first, true)
	if got := in.timeout(addr, "example.", dns.TypeA); got != before {
		t.Fatalf("late timeout changed RTO from %v to %v", before, got)
	}
	if got := in.timeout(addr, "example.", dns.TypeAAAA); got != minTimeout {
		t.Fatalf("AAAA inherited A timeout: %v", got)
	}
}

func TestBackoffIsolatedByZone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv(t)
		z := e.zones["example.org."]
		z.AddText("www.example.org. 300 AAAA 2001:db8::1\n")
		z.Resign()
		r := e.resolver()
		resolve(t, r, query("www.noglue.com.", dns.TypeA, false))
		resolve(t, r, query("www.example.org.", dns.TypeA, false))
		s := e.net.server(addrExampleOrg)
		s.timeout = true
		for i := range backoffAfterFails {
			if err := resolveErr(r, query(fmt.Sprintf("host%d.noglue.com.", i), dns.TypeAAAA, false)); err == nil {
				t.Fatal("expected timeout")
			}
		}
		s.timeout = false
		e.net.reset()
		e.clock.Advance(time.Second)
		resp, err := r.Resolve(t.Context(), query("www.example.org.", dns.TypeAAAA, false))
		if err != nil || len(answerOf(resp, dns.TypeAAAA)) != 1 || e.net.countTo(addrExampleOrg) != 1 {
			t.Fatalf("another zone inherited backoff: %v, %v", resp, err)
		}
	})
}

func TestBackoffRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv(t)
		r := e.resolver()
		s := e.net.server(addrInsecure)
		resolve(t, r, query("www.insecure.com.", dns.TypeA, false))
		s.timeout = true
		for i := range backoffAfterFails {
			if err := resolveErr(r, query(fmt.Sprintf("host%d.insecure.com.", i), dns.TypeA, false)); err == nil {
				t.Fatal("expected timeout")
			}
		}
		s.timeout = false
		e.net.reset()
		e.clock.Advance(5 * time.Second)
		s.delay = 50 * time.Millisecond
		done := make(chan error, 8)
		for i := range cap(done) {
			go func() { done <- resolveErr(r, query(fmt.Sprintf("test%d.insecure.com.", i), dns.TypeA, false)) }()
		}
		ok := 0
		for range cap(done) {
			if <-done == nil {
				ok++
			}
		}
		if ok != 1 || e.net.countTo(addrInsecure) != 1 {
			t.Fatalf("recovery probes: success=%d attempts=%d", ok, e.net.countTo(addrInsecure))
		}
		resolve(t, r, query("fresh.insecure.com.", dns.TypeA, false))
	})
}

func TestPreferStableAuthority(t *testing.T) {
	in := newInfra(time.Now)
	fast := netip.MustParseAddr("192.0.2.1")
	slow := netip.MustParseAddr("192.0.2.2")
	for range 12 {
		in.success(fast, "example.", dns.TypeA, 20*time.Millisecond)
		in.success(slow, "example.", dns.TypeA, 180*time.Millisecond)
	}
	first := 0
	for range 500 {
		addrs, _ := in.pick([]netip.Addr{slow, fast}, "example.", dns.TypeA, nil, 2)
		if addrs[0] == fast {
			first++
		}
	}
	if first < 400 {
		t.Fatalf("fast authority chosen %d/500", first)
	}
}

func TestFailedRecoveryDelaysNextProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv(t)
		r := e.resolver()
		s := e.net.server(addrInsecure)
		resolve(t, r, query("www.insecure.com.", dns.TypeA, false))
		s.timeout = true
		for i := range backoffAfterFails {
			if err := resolveErr(r, query(fmt.Sprintf("host%d.insecure.com.", i), dns.TypeA, false)); err == nil {
				t.Fatal("expected timeout")
			}
		}
		s.timeout = false
		e.net.reset()
		s.handler = func(*dns.Msg) *dns.Msg { return nil }
		e.clock.Advance(probeInterval)
		if err := resolveErr(r, query("probe.insecure.com.", dns.TypeA, false)); err == nil {
			t.Fatal("expected SERVFAIL")
		}
		s.handler = nil
		e.clock.Advance(probeInterval)
		if err := resolveErr(r, query("early.insecure.com.", dns.TypeA, false)); err == nil || e.net.countTo(addrInsecure) != 1 {
			t.Fatal("failed probe cleared backoff")
		}
		e.clock.Advance(probeInterval)
		resolve(t, r, query("recovered.insecure.com.", dns.TypeA, false))
		if r.Stats().RecoveryProbes != 2 {
			t.Fatal(r.Stats())
		}
	})
}
