package cache

import (
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"

	"github.com/pmkol/mosdns-x/pkg/cache/mem_cache"
	"github.com/pmkol/mosdns-x/pkg/dnsutils"
)

func newTestCache(t *testing.T, lazyTTL int) *cachePlugin {
	t.Helper()
	c := &cachePlugin{
		args:    &Args{LazyCacheTTL: lazyTTL, LazyCacheReplyTTL: 5},
		backend: mem_cache.NewMemCache(1024, time.Hour),
	}
	t.Cleanup(func() { c.Close() })
	return c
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
