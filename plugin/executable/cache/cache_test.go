package cache

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/pmkol/mosdns-x/coremain"
	"github.com/pmkol/mosdns-x/pkg/cache/mem_cache"
	"github.com/pmkol/mosdns-x/pkg/dnsutils"
	"github.com/pmkol/mosdns-x/pkg/executable_seq"
	"github.com/pmkol/mosdns-x/pkg/query_context"
	"github.com/pmkol/mosdns-x/plugin/executable/ttl"
)

func newTestCache(t testing.TB, lazyTTL int) *cachePlugin {
	t.Helper()
	c := &cachePlugin{
		BP:           coremain.NewBP("test", PluginType, nil, nil),
		args:         &Args{LazyCacheTTL: lazyTTL, LazyCacheReplyTTL: 5},
		backend:      mem_cache.NewMemCache(1024, time.Hour),
		queryTotal:   prometheus.NewCounter(prometheus.CounterOpts{Name: "query_total"}),
		hitTotal:     prometheus.NewCounter(prometheus.CounterOpts{Name: "hit_total"}),
		lazyHitTotal: prometheus.NewCounter(prometheus.CounterOpts{Name: "lazy_hit_total"}),
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestCachedResponseBufferIsolation(t *testing.T) {
	for _, compress := range []bool{false, true} {
		c := newTestCache(t, 0)
		c.args.CompressResp = compress
		q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
		r := dnsutils.GenEmptyReply(q, dns.RcodeSuccess)
		r.Id = 123
		if err := c.tryStoreMsg("first", r); err != nil {
			t.Fatal(err)
		}
		r.Id = 456
		if err := c.tryStoreMsg("second", r); err != nil {
			t.Fatal(err)
		}
		got, lazy, err := c.lookupCache("first")
		if err != nil || lazy || got == nil || got.Id != 123 {
			t.Fatalf("compressed=%v, got %v, lazy=%v, err=%v", compress, got, lazy, err)
		}
	}
}

func TestCacheMissDownstreamError(t *testing.T) {
	c := newTestCache(t, 0)
	q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	qCtx := query_context.NewContext(q, nil)
	fail := executable_seq.WrapExecutable(&executable_seq.DummyExecutable{WantErr: context.Canceled})
	for _, fallback := range []*dns.Msg{nil, dnsutils.GenEmptyReply(q, dns.RcodeSuccess)} {
		qCtx.SetResponse(fallback)
		if err := c.Exec(t.Context(), qCtx, fail); err != context.Canceled {
			t.Fatalf("unexpected error: %v", err)
		}
		if qCtx.R() != fallback || c.backend.Len() != 0 {
			t.Fatal("failed query changed the fallback or populated the cache")
		}
	}
	r := dnsutils.GenEmptyReply(q, dns.RcodeSuccess)
	if err := c.Exec(t.Context(), qCtx, executable_seq.WrapExecutable(&executable_seq.DummyExecutable{WantR: r})); err != nil {
		t.Fatal(err)
	}
	qCtx.SetResponse(nil)
	if err := c.Exec(t.Context(), qCtx, fail); err != nil || qCtx.R() == nil {
		t.Fatalf("expected a cache hit after success, got %v, err=%v", qCtx.R(), err)
	}
}

func TestCacheMissRestoresFallback(t *testing.T) {
	c := newTestCache(t, 0)
	q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	limit, err := ttl.Init(nil, &ttl.Args{MaximumTTL: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, first := range []executable_seq.Executable{
		&executable_seq.DummyExecutable{WantR: dnsutils.GenEmptyReply(q, dns.RcodeSuccess)},
		limit.(executable_seq.Executable),
	} {
		qCtx := query_context.NewContext(q, nil)
		fallback := dnsutils.GenEmptyReply(q, dns.RcodeSuccess)
		qCtx.SetResponse(fallback)
		next := executable_seq.WrapExecutable(first)
		next.LinkNext(executable_seq.WrapExecutable(&executable_seq.DummyExecutable{WantErr: context.Canceled}))
		if err := c.Exec(t.Context(), qCtx, next); err != context.Canceled {
			t.Fatalf("unexpected error: %v", err)
		}
		if qCtx.R() != fallback || fallback.Ns[0].Header().Ttl != 300 || c.backend.Len() != 0 {
			t.Errorf("failed chain starting with %T did not preserve fallback: %v", first, qCtx.R())
		}
	}
}

func TestLazyUpdateDownstreamError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTestCache(t, 60)
		q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
		key, err := c.getMsgKey(q)
		if err != nil {
			t.Fatal(err)
		}
		r := dnsutils.GenEmptyReply(q, dns.RcodeSuccess)
		r.Ns[0].Header().Ttl = 1
		if err := c.tryStoreMsg(key, r); err != nil {
			t.Fatal(err)
		}
		_, stored, expires := c.backend.Get(key)
		time.Sleep(time.Second)
		qCtx := query_context.NewContext(q, nil)
		qCtx.SetResponse(dnsutils.GenEmptyReply(q, dns.RcodeSuccess))
		fail := executable_seq.WrapExecutable(&executable_seq.DummyExecutable{WantErr: context.DeadlineExceeded})
		if err := c.Exec(t.Context(), qCtx, fail); err != nil {
			t.Fatal(err)
		}
		if got := qCtx.R(); got == nil || len(got.Ns) != 1 || got.Ns[0].Header().Ttl != 5 {
			t.Fatalf("expected lazy hit, got %v", got)
		}
		synctest.Wait()
		if _, s, e := c.backend.Get(key); !s.Equal(stored) || !e.Equal(expires) {
			t.Fatal("failed refresh renewed the entry")
		}
	})
}

func TestLazyUpdateRcode(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTestCache(t, 60)
		c.args.CompressResp = true
		q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
		r := new(dns.Msg).SetReply(q)
		r.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1},
			A:   net.IPv4(192, 0, 2, 1),
		}}
		refresh := func(reply *dns.Msg) (*dns.Msg, bool) {
			t.Helper()
			if err := c.tryStoreMsg("key", r); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Second)
			c.doLazyUpdate("key", query_context.NewContext(q, nil), executable_seq.WrapExecutable(&executable_seq.DummyExecutable{WantR: reply}))
			synctest.Wait()
			got, lazy, err := c.lookupCache("key")
			if err != nil {
				t.Fatal(err)
			}
			return got, lazy
		}
		if got, lazy := refresh(new(dns.Msg).SetRcode(q, dns.RcodeServerFailure)); !lazy || got == nil || len(got.Answer) != 1 {
			t.Fatalf("lost stale answer on SERVFAIL: %v", got)
		}
		nx := dnsutils.GenEmptyReply(q, dns.RcodeNameError)
		nx.Truncated = true
		if got, lazy := refresh(nx); !lazy || got == nil || len(got.Answer) != 1 {
			t.Fatalf("lost stale answer on truncated response: %v", got)
		}
		nx.Truncated = false
		if got, _ := refresh(nx); got != nil || c.backend.Len() != 0 {
			t.Errorf("expected cache miss after NXDOMAIN: %v", got)
		}
		if err := c.tryStoreMsg("key", r); err != nil {
			t.Fatal(err)
		}
		time.Sleep(59 * time.Second)
		c.doLazyUpdate("key", query_context.NewContext(q, nil), executable_seq.WrapExecutable(&executable_seq.DummyExecutable{WantR: nx, WantSleep: 2 * time.Second}))
		time.Sleep(time.Second)
		r.Answer[0].Header().Ttl = 30
		if err := c.tryStoreMsg("key", r); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if got, lazy, err := c.lookupCache("key"); err != nil || lazy || got == nil || len(got.Answer) != 1 {
			t.Fatalf("late NXDOMAIN replaced a new address: %v, %v", got, err)
		}
	})
}

type blockedUpdate struct {
	executable_seq.NodeLinker
	calls   atomic.Int32
	release chan struct{}
}

func (u *blockedUpdate) Exec(ctx context.Context, qCtx *query_context.Context, _ executable_seq.ExecutableChainNode) error {
	u.calls.Add(1)
	select {
	case <-u.release:
		return nil
	case <-ctx.Done():
	}
	qCtx.SetResponse(dnsutils.GenEmptyReply(qCtx.Q(), dns.RcodeSuccess))
	return nil
}

func TestLazyUpdateConcurrentKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTestCache(t, 60)
		next := new(blockedUpdate)
		a := query_context.NewContext(new(dns.Msg).SetQuestion("a.example.", dns.TypeA), nil)
		b := query_context.NewContext(new(dns.Msg).SetQuestion("b.example.", dns.TypeA), nil)
		c.doLazyUpdate("a", a, next)
		c.doLazyUpdate("b", b, next)
		for range 49 {
			go c.doLazyUpdate("a", a.Copy(), next)
			go c.doLazyUpdate("b", b.Copy(), next)
		}
		synctest.Wait()
		if got := next.calls.Load(); got != 2 {
			t.Fatalf("got %d updates, want one per key", got)
		}
		time.Sleep(defaultLazyUpdateTimeout)
		synctest.Wait()
		if c.backend.Len() != 0 || a.R() != nil || b.R() != nil {
			t.Fatal("timed out update populated cache or changed caller response")
		}
		for range 2 {
			r := dnsutils.GenEmptyReply(a.Q(), dns.RcodeSuccess)
			c.doLazyUpdate("a", a, executable_seq.WrapExecutable(&executable_seq.DummyExecutable{WantR: r}))
			synctest.Wait()
			if v, stored, _ := c.backend.Get("a"); v == nil || !stored.Equal(time.Now()) {
				t.Fatal("next update did not run")
			}
			time.Sleep(time.Second)
		}
	})
}

func BenchmarkLazyUpdateBusy(b *testing.B) {
	c := newTestCache(b, 60)
	qCtx := query_context.NewContext(new(dns.Msg).SetQuestion("example.com.", dns.TypeA), nil)
	next := &blockedUpdate{release: make(chan struct{})}
	defer close(next.release)
	c.doLazyUpdate("key", qCtx, next)
	b.ReportAllocs()
	for b.Loop() {
		c.doLazyUpdate("key", qCtx, next)
	}
}

func TestEmptyAnswerTTL(t *testing.T) {
	for _, tt := range []struct {
		name    string
		ttl     uint32
		minimum uint32
		lazyTTL int
		wantTTL uint32
	}{
		{"soa ttl", 30, 300, 0, 30},
		{"soa minimum", 300, 30, 0, 30},
		{"long ttl", 900, 600, 0, 600},
		{"lazy soa ttl", 30, 300, 120, 30},
		{"lazy soa minimum", 300, 30, 120, 30},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newTestCache(t, tt.lazyTTL)
				c.args.CompressResp = tt.lazyTTL > 0
				q := new(dns.Msg).SetQuestion("example.com.", dns.TypeAAAA)
				r := dnsutils.GenEmptyReply(q, dns.RcodeSuccess)
				soa := r.Ns[0].(*dns.SOA)
				soa.Hdr.Ttl, soa.Minttl = tt.ttl, tt.minimum
				if err := c.tryStoreMsg("key", r); err != nil {
					t.Fatal(err)
				}
				_, stored, expires := c.backend.Get("key")
				wantRetention := tt.wantTTL
				if tt.lazyTTL > 0 {
					wantRetention = uint32(tt.lazyTTL)
				}
				if expires.Sub(stored) != time.Duration(wantRetention)*time.Second {
					t.Fatalf("retention = %v, want %ds", expires.Sub(stored), wantRetention)
				}

				time.Sleep(time.Duration(tt.wantTTL-1) * time.Second)
				got, lazy, err := c.lookupCache("key")
				if err != nil || got == nil || lazy || got.Ns[0].Header().Ttl != 1 {
					t.Fatalf("expected fresh response with 1s remaining, got %v, lazy=%v, err=%v", got, lazy, err)
				}
				time.Sleep(time.Second)
				got, lazy, err = c.lookupCache("key")
				if err != nil {
					t.Fatal(err)
				}
				if tt.lazyTTL > 0 {
					if got == nil || !lazy || got.Ns[0].Header().Ttl != 5 {
						t.Fatalf("expected lazy response, got %v, lazy=%v", got, lazy)
					}
				} else if got != nil || lazy {
					t.Fatalf("expected cache miss, got %v, lazy=%v", got, lazy)
				}
			})
		})
	}
}

func TestSOATTLWithShorterAdditionalRecord(t *testing.T) {
	for _, lazyTTL := range []int{0, 600} {
		synctest.Test(t, func(t *testing.T) {
			c := newTestCache(t, lazyTTL)
			q := new(dns.Msg).SetQuestion("example.com.", dns.TypeAAAA)
			r := dnsutils.GenEmptyReply(q, dns.RcodeSuccess)
			soa := r.Ns[0].(*dns.SOA)
			soa.Hdr.Ttl, soa.Minttl = 300, 120
			r.Extra = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: soa.Ns, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 5},
				A:   net.IPv4(192, 0, 2, 1),
			}}
			if err := c.tryStoreMsg("key", r); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Second)
			got, lazy, err := c.lookupCache("key")
			if err != nil || got == nil || lazy {
				t.Fatalf("expected fresh response, got %v, lazy=%v, err=%v", got, lazy, err)
			}
			if got.Ns[0].Header().Ttl != 119 || got.Extra[0].Header().Ttl != 4 {
				t.Fatalf("unexpected remaining TTLs: %v", got)
			}
			time.Sleep(4 * time.Second)
			got, lazy, err = c.lookupCache("key")
			if err != nil || lazy != (lazyTTL > 0) || (got != nil) != lazy {
				t.Fatalf("unexpected response after additional record expired: %v, lazy=%v, err=%v", got, lazy, err)
			}
		})
	}
}

func TestAgePositiveResponse(t *testing.T) {
	c := newTestCache(t, 3600)
	q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	r := new(dns.Msg).SetReply(q)
	r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Rrtype: dns.TypeA, Ttl: 60}}}
	r.Ns = []dns.RR{&dns.NS{Hdr: dns.RR_Header{Rrtype: dns.TypeNS, Ttl: 20}}}
	r.Extra = []dns.RR{&dns.A{Hdr: dns.RR_Header{Rrtype: dns.TypeA, Ttl: 5}}}
	r.SetEdns0(1232, true)
	got := r.Copy()
	if !c.ageResponse(got, 5*time.Second-time.Nanosecond) || got.Answer[0].Header().Ttl != 56 || got.Ns[0].Header().Ttl != 16 || got.Extra[0].Header().Ttl != 1 || !got.IsEdns0().Do() {
		t.Fatalf("bad remaining TTL: %v", got)
	}
	if c.ageResponse(r.Copy(), 5*time.Second) || c.ageResponse(r.Copy(), (1<<32)*time.Second) {
		t.Fatal("expired record treated as fresh")
	}
	r.Answer[0].Header().Ttl = 0
	if c.ageResponse(r, 0) {
		t.Fatal("zero TTL treated as fresh")
	}
}

func TestBackendExpiration(t *testing.T) {
	for _, ttl := range []uint32{1, 60} {
		synctest.Test(t, func(t *testing.T) {
			c := newTestCache(t, 10)
			q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
			r := new(dns.Msg).SetReply(q)
			r.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
				A:   net.IPv4(192, 0, 2, 1),
			}}
			if err := c.tryStoreMsg("key", r); err != nil {
				t.Fatal(err)
			}
			time.Sleep(9 * time.Second)
			got, lazy, err := c.lookupCache("key")
			if err != nil || got == nil || lazy != (ttl == 1) {
				t.Fatalf("unexpected response before expiration: %v, lazy=%v, err=%v", got, lazy, err)
			}
			time.Sleep(time.Second)
			got, lazy, err = c.lookupCache("key")
			if err != nil || got != nil || lazy {
				t.Fatalf("expected cache miss at expiration, got %v, lazy=%v, err=%v", got, lazy, err)
			}
		})
	}
}

func TestEmptyAnswerWithoutSOA(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := new(dns.Msg).SetQuestion("example.com.", dns.TypeAAAA)
		r := new(dns.Msg).SetReply(q)
		r.SetEdns0(1232, false)
		c := newTestCache(t, 0)
		if err := c.tryStoreMsg("key", r); err != nil {
			t.Fatal(err)
		}
		if c.backend.Len() != 0 {
			t.Fatal("stored an empty answer without a TTL")
		}

		c.args.LazyCacheTTL = 600
		if err := c.tryStoreMsg("key", r); err != nil {
			t.Fatal(err)
		}
		time.Sleep(299 * time.Second)
		if got, lazy, err := c.lookupCache("key"); err != nil || got == nil || lazy {
			t.Fatalf("expected fresh response, got %v, lazy=%v, err=%v", got, lazy, err)
		}
		time.Sleep(time.Second)
		if got, lazy, err := c.lookupCache("key"); err != nil || got == nil || !lazy {
			t.Fatalf("expected lazy response, got %v, lazy=%v, err=%v", got, lazy, err)
		}
	})
}
