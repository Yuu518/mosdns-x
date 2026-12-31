package recursor

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

func (in *infra) status(addr netip.Addr, p proto) encryptedState {
	s := in.get(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.transport(p).status(in.now())
}

func encryptedOn(o *Opts) {
	o.OpportunisticDoQ = true
	o.OpportunisticDoT = true
}

func TestEncryptedFailover(t *testing.T) {
	synctest.Test(t, checkEncryptedFailover)
}

func checkEncryptedFailover(t *testing.T) {
	e := newTestEnv(t)
	s := e.net.server(addrInsecure)
	s.dot, s.doq = true, true
	s.delay = 5 * time.Millisecond
	r := e.resolver(encryptedOn)
	a := netip.MustParseAddr(addrInsecure)
	resolve(t, r, query("www.insecure.com.", dns.TypeA, false))
	waitFor(t, "encrypted probes", func() bool {
		return r.infra.status(a, protoDoT) == encryptedOK && r.infra.status(a, protoDoQ) == encryptedOK
	})
	before := r.Stats()
	if before.DoTProbeSuccesses == 0 || before.DoQProbeSuccesses == 0 {
		t.Fatal(before)
	}
	ask := func(name string, want ...proto) {
		t.Helper()
		e.net.reset()
		resolve(t, r, query(name+".insecure.com.", dns.TypeA, false))
		var got []proto
		for _, q := range e.net.queries() {
			if q.addr == a {
				got = append(got, q.proto)
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("got %v want %v", got, want)
		}
	}
	ask("first", protoDoQ)
	s.doqBreak = true
	ask("second", protoDoQ, protoDoT)
	s.dotBreak = true
	ask("third", protoDoQ, protoDoT, protoUDP)
	ask("fourth", protoDoT, protoUDP)
	ask("last", protoUDP)
	after := r.Stats()
	if after.DoTQueries-before.DoTQueries != 3 || after.DoQQueries-before.DoQQueries != 3 ||
		after.DoTSuccesses-before.DoTSuccesses != 1 || after.DoQSuccesses-before.DoQSuccesses != 1 ||
		after.PlaintextFallbacks-before.PlaintextFallbacks != 2 || after.UpstreamResponses-before.UpstreamResponses != 5 ||
		after.EncryptedRatio != float64(after.DoTSuccesses+after.DoQSuccesses)/float64(after.UpstreamResponses) {
		t.Fatalf("before %+v after %+v", before, after)
	}
}

type encryptedZoneRefusal struct {
	*fakeNet
}

func (n encryptedZoneRefusal) exchange(ctx context.Context, addr netip.Addr, q *dns.Msg, p proto) (*dns.Msg, error) {
	m, err := n.fakeNet.exchange(ctx, addr, q, p)
	if err == nil && (p == protoDoQ || p == protoDoT) && dns.IsSubDomain("noglue.com.", q.Question[0].Name) {
		return new(dns.Msg).SetRcode(q, dns.RcodeRefused), nil
	}
	return m, err
}

func TestEncryptedZoneRefusal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv(t)
		s := e.net.server(addrExampleOrg)
		s.dot, s.doq = true, true
		e.zones["noglue.com."].AddText("other.noglue.com. 300 A 192.0.2.41\n")
		r := e.resolver(encryptedOn, func(o *Opts) { o.exchanger = encryptedZoneRefusal{e.net} })
		resolve(t, r, query("www.example.org.", dns.TypeA, true))
		synctest.Wait()
		a := netip.MustParseAddr(addrExampleOrg)
		for _, name := range []string{"www.noglue.com.", "other.noglue.com."} {
			e.net.reset()
			resp := resolve(t, r, query(name, dns.TypeA, true))
			if !hasType(resp.Answer, dns.TypeA) {
				t.Fatalf("unexpected answer: %v", resp)
			}
			var got []proto
			for _, q := range e.net.queries() {
				if q.addr == a && q.name == name {
					got = append(got, q.proto)
				}
			}
			if !slices.Equal(got, []proto{protoDoQ, protoDoT, protoUDP}) {
				t.Fatalf("unexpected fallback order: %v", got)
			}
		}
		if r.infra.status(a, protoDoQ) != encryptedOK || r.infra.status(a, protoDoT) != encryptedOK {
			t.Fatal("zone refusal disabled encryption for the entire server")
		}
	})
}

func TestEncryptedSelection(t *testing.T) {
	e := newTestEnv(t)
	r := e.resolver(dotOn)
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	const zone = "example."
	in := r.infra
	for range 12 {
		in.success(a, zone, dns.TypeA, 20*time.Millisecond)
		in.success(b, zone, dns.TypeA, 35*time.Millisecond)
	}
	in.setEncrypted(in.get(b), protoDoT, true, 0)
	pick := func(avoid map[netip.Addr]bool) netip.Addr {
		chosen, _ := in.pick([]netip.Addr{a, b}, zone, dns.TypeA, avoid, 2)
		return chosen[0]
	}
	for range 100 {
		if pick(nil) != b || pick(map[netip.Addr]bool{b: true}) != a {
			t.Fatal("incorrect encrypted preference")
		}
	}
	before := in.timeout(b, zone, dns.TypeA)
	in.encryptedSuccess(b, protoDoT, retryKey{zone, dns.TypeA}, time.Second)
	if in.timeout(b, zone, dns.TypeA) != before || pick(nil) != a {
		t.Fatal("encrypted RTT changed UDP timeout or overrode faster authority")
	}
}

func TestEncryptedProbeLifecycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv(t)
		a := netip.MustParseAddr(addrInsecure)
		s := e.net.server(addrInsecure)
		s.timeout = true
		r := e.resolver(func(o *Opts) { o.OpportunisticDoQ = true })
		for range 64 {
			go r.startProbe(a, "insecure.com.", protoDoQ)
		}
		synctest.Wait()
		if e.net.countTo(addrInsecure) != 1 || r.Stats().DoQProbes != 1 {
			t.Fatal("concurrent probes were not coalesced")
		}
		r.Close()
		r.startProbe(a, "insecure.com.", protoDoQ)
		synctest.Wait()
		if r.infra.status(a, protoDoQ) != encryptedUnknown || r.Stats().DoQProbes != 1 || len(r.probeSem) != 0 {
			t.Fatal("probe outlived shutdown or recorded a cancelled attempt")
		}
	})
}

func TestEncryptedCanceledQuery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv(t)
		a := netip.MustParseAddr(addrInsecure)
		e.net.server(addrInsecure).timeout = true
		r := e.resolver(func(o *Opts) { o.OpportunisticDoQ = true })
		r.infra.setEncrypted(r.infra.get(a), protoDoQ, true, 0)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
		defer cancel()
		_, err := r.exchangeOnce(ctx, a, "insecure.com.", query("www.insecure.com.", dns.TypeA, false))
		if !errors.Is(err, context.DeadlineExceeded) || r.infra.status(a, protoDoQ) != encryptedOK ||
			r.Stats().PlaintextFallbacks != 0 || r.Stats().DoTProbes != 0 || e.net.countTo(addrInsecure) != 1 {
			t.Fatalf("cancelled exchange: %v %+v", err, r.Stats())
		}
	})
}

func TestEncryptedProtocolRTT(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv(t)
		a := netip.MustParseAddr(addrInsecure)
		s := e.net.server(addrInsecure)
		s.dot, s.doq = true, true
		r := e.resolver(encryptedOn)
		for _, p := range []proto{protoDoQ, protoDoT} {
			s.delay = 400 * time.Millisecond
			if p == protoDoT {
				s.delay = 20 * time.Millisecond
			}
			r.startProbe(a, "insecure.com.", p)
			synctest.Wait()
			time.Sleep(s.delay)
			synctest.Wait()
		}
		if plan := r.infra.plan(a); plan.ready[0].proto != protoDoT || plan.ready[1].proto != protoDoQ {
			t.Fatalf("slow probe preferred: %+v", plan)
		}
		key := retryKey{"insecure.com.", dns.TypeA}
		for range 12 {
			r.infra.encryptedSuccess(a, protoDoT, key, 600*time.Millisecond)
			r.infra.encryptedSuccess(a, protoDoQ, key, 30*time.Millisecond)
		}
		plan := r.infra.plan(a)
		if plan.ready[0].proto != protoDoQ || plan.ready[0].timeout >= plan.ready[1].timeout || r.infra.timeout(a, key.zone, key.qtype) != unknownTimeout {
			t.Fatalf("incorrect independent timeouts: %+v", plan)
		}
	})
}

func TestEncryptedZeroProbeRTT(t *testing.T) {
	e := newTestEnv(t)
	r := e.resolver(encryptedOn)
	a := netip.MustParseAddr(addrInsecure)
	s := r.infra.get(a)
	r.infra.setEncrypted(s, protoDoQ, true, 0)
	r.infra.setEncrypted(s, protoDoT, true, time.Millisecond)
	if got := r.infra.plan(a).ready[0].proto; got != protoDoQ {
		t.Fatalf("zero duration probe treated as unknown: %v", got)
	}
}

func TestEncryptedProbeBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv(t)
		r := e.resolver(encryptedOn)
		a := netip.MustParseAddr(addrInsecure)
		server := e.net.server(addrInsecure)
		server.doq = true
		n := 0
		ask := func(after time.Duration, wantProbes int) {
			t.Helper()
			e.clock.Advance(after)
			e.net.reset()
			n++
			resolve(t, r, query(fmt.Sprintf("retry%d.insecure.com.", n), dns.TypeA, false))
			synctest.Wait()
			got := e.net.count(func(q fakeQuery) bool { return q.addr == a && q.proto == protoDoT && q.qtype == dns.TypeSOA })
			if got != wantProbes {
				t.Fatalf("query %d after %v: got %d DoT probes, want %d", n, after, got, wantProbes)
			}
			if n > 1 && e.net.count(func(q fakeQuery) bool { return q.addr == a && q.proto == protoDoQ && q.qtype == dns.TypeA }) != 1 {
				t.Fatalf("DoT failure affected DoQ on query %d", n)
			}
		}
		ask(0, 1)
		for _, delay := range []time.Duration{30 * time.Second, time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour} {
			ask(delay-time.Second, 0)
			ask(time.Second, 1)
		}
		server.dot = true
		ask(24*time.Hour-time.Second, 0)
		ask(time.Second, 1)
		if r.Stats().DoTProbeSuccesses != 1 {
			t.Fatal("DoT failed to recover")
		}
	})
}

func TestConcurrentEncryptedTimeouts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv(t)
		s := e.net.server(addrInsecure)
		s.dot = true
		r := e.resolver(dotOn)
		resolve(t, r, query("www.insecure.com.", dns.TypeA, false))
		synctest.Wait()
		e.net.add(addrInsecure, &fakeServer{timeout: true})
		const clients = 8
		errs := make(chan error, clients)
		for i := range clients {
			go func() {
				_, err := r.Resolve(t.Context(), query(fmt.Sprintf("burst%d.insecure.com.", i), dns.TypeA, false))
				errs <- err
			}()
		}
		synctest.Wait()
		e.net.add(addrInsecure, s)
		for range clients {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}
		if stats := r.Stats(); stats.DoTQueries != clients || stats.PlaintextFallbacks != clients {
			t.Fatalf("unexpected fallback counts: %+v", stats)
		}
		resolve(t, r, query("retry.insecure.com.", dns.TypeA, false))
		if r.Stats().DoTSuccesses != 1 {
			t.Fatal("concurrent failures disabled the next DoT attempt")
		}
	})
}
