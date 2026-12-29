package recursor

import (
	"context"
	"net/netip"
	"testing"
	"testing/synctest"

	"github.com/miekg/dns"
)

type blockingExchange struct {
	*fakeNet
	name               string
	started            chan context.Context
	release            chan struct{}
	releaseAfterCancel chan struct{}
}

func (e *blockingExchange) exchange(ctx context.Context, addr netip.Addr, q *dns.Msg, p proto) (*dns.Msg, error) {
	if q.Question[0].Name == e.name {
		e.started <- ctx
		select {
		case <-e.release:
		case <-ctx.Done():
			if e.releaseAfterCancel != nil {
				<-e.releaseAfterCancel
			}
			return nil, ctx.Err()
		}
	}
	return e.fakeNet.exchange(ctx, addr, q, p)
}

func blockingResolver(t *testing.T, name string) (*Resolver, *blockingExchange) {
	t.Helper()
	e := newTestEnv(t)
	ex := &blockingExchange{fakeNet: e.net, name: name, started: make(chan context.Context, 4), release: make(chan struct{})}
	r := e.resolver(func(o *Opts) {
		o.exchanger = ex
		o.DisableDNSSEC = true
		o.DisableQNameMin = true
	})
	return r, ex
}

func resolveAsync(ctx context.Context, r *Resolver, name string) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := r.Resolve(ctx, query(name, dns.TypeA, false))
		done <- err
	}()
	return done
}

func TestSharedResponseIsolation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const name = "www.example.com."
		r, ex := blockingResolver(t, name)
		var replies [2]*dns.Msg
		for i := range replies {
			go func() {
				q := query(name, dns.TypeA, i == 1)
				q.Id = uint16(i)
				resp, err := r.Resolve(t.Context(), q)
				if err != nil {
					t.Error(err)
					return
				}
				replies[i] = resp
			}()
		}
		synctest.Wait()
		if len(ex.started) != 1 {
			t.Fatal("queries did not share the exchange")
		}
		close(ex.release)
		synctest.Wait()
		for i, resp := range replies {
			if resp == nil || resp.Id != uint16(i) || resp.IsEdns0().Do() != (i == 1) || len(answerOf(resp, dns.TypeA)) == 0 {
				t.Fatalf("invalid response for waiter %d: %v", i, resp)
			}
		}
		change := func(resp *dns.Msg) {
			rr := answerOf(resp, dns.TypeA)[0].(*dns.A)
			rr.Hdr.Ttl = 0
			rr.A[0] = 0
		}
		check := func(resp *dns.Msg) {
			rr := answerOf(resp, dns.TypeA)[0].(*dns.A)
			if rr.Hdr.Ttl == 0 || rr.A.String() != "192.0.2.1" {
				t.Fatal("shared a mutable record with another waiter or cache")
			}
		}
		change(replies[0])
		check(replies[1])
		solo := resolve(t, r, query(name, dns.TypeA, false))
		check(solo)
		change(solo)
		check(resolve(t, r, query(name, dns.TypeA, false)))
	})
}

func TestSharedCancellation(t *testing.T) {
	const name = "www.example.com."
	for _, target := range []string{name, "."} {
		t.Run(target, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, ex := blockingResolver(t, target)
				first, cancelFirst := context.WithCancel(t.Context())
				defer cancelFirst()
				done := resolveAsync(first, r, name)
				upstream := <-ex.started
				second := name
				if target == "." {
					second = "other.example.com."
				}
				waiter := resolveAsync(t.Context(), r, second)
				synctest.Wait()
				cancelFirst()
				if err := <-done; err != context.Canceled {
					t.Fatalf("first query returned %v", err)
				}
				synctest.Wait()
				if upstream.Err() != nil || len(ex.started) != 0 {
					t.Fatal("shared exchange canceled or duplicated with a live waiter")
				}
				close(ex.release)
				if err := <-waiter; err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

func TestLastWaiterCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const name = "www.example.com."
		r, ex := blockingResolver(t, name)
		ex.releaseAfterCancel = make(chan struct{}, 1)
		defer close(ex.releaseAfterCancel)
		ctx, cancel := context.WithCancel(t.Context())
		done := resolveAsync(ctx, r, name)
		upstream := <-ex.started
		other, cancelOther := context.WithCancel(t.Context())
		waiter := resolveAsync(other, r, name)
		synctest.Wait()
		cancel()
		if err := <-done; err != context.Canceled {
			t.Fatalf("canceled query returned %v", err)
		}
		cancelOther()
		if err := <-waiter; err != context.Canceled {
			t.Fatalf("last waiter returned %v", err)
		}
		synctest.Wait()
		if upstream.Err() != context.Canceled {
			t.Fatalf("abandoned upstream context error = %v", upstream.Err())
		}
		next := resolveAsync(t.Context(), r, name)
		synctest.Wait()
		ex.releaseAfterCancel <- struct{}{}
		synctest.Wait()
		joined := resolveAsync(t.Context(), r, name)
		synctest.Wait()
		if len(ex.started) != 1 {
			t.Fatalf("expected one replacement exchange, got %d", len(ex.started))
		}
		close(ex.release)
		if err := <-next; err != nil {
			t.Fatal(err)
		}
		if err := <-joined; err != nil {
			t.Fatal(err)
		}
	})
}

func TestSharedResolveClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const name = "www.example.com."
		r, ex := blockingResolver(t, ".")
		done := resolveAsync(t.Context(), r, name)
		upstream := <-ex.started
		waiter := resolveAsync(t.Context(), r, name)
		synctest.Wait()
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
		if upstream.Err() != context.Canceled || len(r.pending.calls) != 0 {
			t.Fatal("resolver closed with an active query")
		}
		for _, result := range []<-chan error{done, waiter, resolveAsync(t.Context(), r, name)} {
			if err := <-result; err != errClosed {
				t.Fatalf("query returned %v after close", err)
			}
		}
	})
}

func TestCanceledBeforeResolve(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _ := blockingResolver(t, ".")
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := <-resolveAsync(ctx, r, "www.example.com."); err != context.Canceled {
			t.Fatalf("canceled query returned %v", err)
		}
		synctest.Wait()
		if r.Stats().UpstreamQueries != 0 {
			t.Fatal("started upstream query for a canceled request")
		}
	})
}

func TestSharedTimeoutStats(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv(t)
		r := e.resolver()
		resolve(t, r, query("www.insecure.com.", dns.TypeA, false))
		e.net.server(addrInsecure).timeout = true
		before := r.Stats()
		done := make(chan error, 6)
		for range cap(done) {
			go func() { _, err := r.Resolve(t.Context(), query("www.insecure.com.", dns.TypeAAAA, false)); done <- err }()
		}
		for range cap(done) {
			if <-done == nil {
				t.Fatal("expected timeout")
			}
		}
		after := r.Stats()
		if after.Errors-before.Errors != 6 || after.CoalescedQueries-before.CoalescedQueries != 5 || after.UpstreamTimeouts-before.UpstreamTimeouts != 1 || after.UpstreamQueries-before.UpstreamQueries != 1 {
			t.Fatalf("unexpected counters: before=%+v after=%+v", before, after)
		}
	})
}

func TestSharedAuthorityCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const name = "ns.example.org."
		e := newTestEnv(t)
		ex := &blockingExchange{fakeNet: e.net, name: name, started: make(chan context.Context, 4), release: make(chan struct{})}
		r := e.resolver(func(o *Opts) { o.exchanger = ex; o.DisableDNSSEC = true })
		addr := netip.MustParseAddr(addrExampleOrg)
		sp := &step{zone: "example.org.", qn: name, qt: dns.TypeA}
		send := func(ctx context.Context, st *reqShared) <-chan error {
			done := make(chan error, 1)
			go func() { _, err := r.send(ctx, st, sp, addr); done <- err }()
			return done
		}
		first, cancel := context.WithCancel(t.Context())
		defer cancel()
		st1, st2 := newReqShared(), newReqShared()
		leader := send(first, st1)
		upstream := <-ex.started
		follower := send(t.Context(), st2)
		synctest.Wait()
		cancel()
		if err := <-leader; err != context.Canceled {
			t.Fatal(err)
		}
		synctest.Wait()
		if upstream.Err() != nil || len(ex.started) != 0 {
			t.Fatal("upstream exchange was duplicated or canceled")
		}
		close(ex.release)
		if err := <-follower; err != nil {
			t.Fatal(err)
		}
		if st1.budget.Load() != queryBudget-1 || st2.budget.Load() != queryBudget-1 || r.Stats().UpstreamQueries != 1 {
			t.Fatal("incorrect logical or physical accounting")
		}
	})
}

func TestRecursionLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const name = "busy.insecure.com."
		e := newTestEnv(t)
		ex := &blockingExchange{fakeNet: e.net, name: name, started: make(chan context.Context, 4), release: make(chan struct{})}
		r := e.resolver(func(o *Opts) { o.exchanger = ex; o.MaxConcurrentQueries = 1 })
		q := query("www.insecure.com.", dns.TypeA, false)
		resolve(t, r, q)
		first := resolveAsync(t.Context(), r, name)
		<-ex.started
		joined := resolveAsync(t.Context(), r, name)
		synctest.Wait()
		if len(resolve(t, r, q).Answer) == 0 {
			t.Fatal("lost cache hit")
		}
		if err := <-resolveAsync(t.Context(), r, "other.insecure.com."); err != errOverloaded {
			t.Fatalf("expected overload, got %v", err)
		}
		close(ex.release)
		for _, done := range []<-chan error{first, joined} {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		if stats := r.Stats(); stats.Overloaded != 1 || stats.CoalescedQueries != 1 {
			t.Fatal(stats)
		}
		resolve(t, r, query("other.insecure.com.", dns.TypeA, false))
	})
}

func TestExchangeLimitPreservesDelegation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const busy = "busy.insecure.com."
		e := newTestEnv(t)
		ex := &blockingExchange{fakeNet: e.net, name: busy, started: make(chan context.Context, 1), release: make(chan struct{})}
		r := e.resolver(func(o *Opts) { o.exchanger = ex; o.MaxConcurrentExchanges = 1 })
		resolve(t, r, query("www.noglue.com.", dns.TypeA, false))
		resolve(t, r, query("www.insecure.com.", dns.TypeA, false))
		r.cache.delSet("ns.example.org.", dns.TypeA)
		r.cache.parent.Del(setKey("ns.example.org.", dns.TypeA))
		first := resolveAsync(t.Context(), r, busy)
		<-ex.started
		if err := <-resolveAsync(t.Context(), r, "other.noglue.com."); err != errOverloaded {
			t.Fatalf("unexpected result: %v", err)
		}
		if r.cache.getSet("noglue.com.", dns.TypeNS, trustAuthority) == nil {
			t.Fatal("removed delegation while overloaded")
		}
		close(ex.release)
		if err := <-first; err != nil {
			t.Fatal(err)
		}
		resolve(t, r, query("other.noglue.com.", dns.TypeA, false))
	})
}
