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
		in.markLame(a, fmt.Sprintf("z%d.example.", i))
	}
	if n := len(in.get(a).lame); n > 64 {
		t.Fatalf("unbounded lame entries: %d", n)
	}
	clock.Advance(16 * time.Minute)
	in.markLame(a, "new.example.")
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
		if err := resolveErr(r, query("www.insecure.com.", dns.TypeAAAA, false)); err == nil {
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
	in.success(addr, dns.TypeA, 10*time.Millisecond)
	first := in.timeout(addr, dns.TypeA)
	in.failure(addr, dns.TypeA, first, true)
	in.failure(addr, dns.TypeA, in.timeout(addr, dns.TypeA), true)
	before := in.timeout(addr, dns.TypeA)
	in.failure(addr, dns.TypeA, first, true)
	if got := in.timeout(addr, dns.TypeA); got != before {
		t.Fatalf("late timeout changed RTO from %v to %v", before, got)
	}
	if got := in.timeout(addr, dns.TypeAAAA); got != minTimeout {
		t.Fatalf("AAAA inherited A timeout: %v", got)
	}
}
