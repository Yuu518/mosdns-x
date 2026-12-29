package recursor

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

func TestEncryptedCacheRestart(t *testing.T) {
	e := newTestEnv(t)
	path := filepath.Join(t.TempDir(), "encrypted.json")
	enable := func(o *Opts) {
		encryptedOn(o)
		o.EncryptedCacheFile = path
	}
	a := netip.MustParseAddr(addrInsecure)
	e.net.server(addrInsecure).doq = true
	r := e.resolver(enable)
	r.startProbe(a, "insecure.com.", protoDoT)
	r.startProbe(a, "insecure.com.", protoDoQ)
	waitFor(t, "probe results", func() bool {
		return r.infra.status(a, protoDoQ) == encryptedOK && r.infra.status(a, protoDoT) == encryptedFailed
	})
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || bytes.Contains(data, []byte("insecure.com")) {
		t.Fatalf("cache %s: %v", data, err)
	}
	e.clock.Advance(29 * time.Second)
	e.net.reset()
	r = e.resolver(enable)
	if _, err := r.exchangeOnce(context.Background(), a, "insecure.com.", query("www.insecure.com.", dns.TypeA, false)); err != nil {
		t.Fatal(err)
	}
	if log := e.net.queries(); len(log) != 1 || log[0].proto != protoDoQ || r.infra.status(a, protoDoT) != encryptedFailed || r.Stats().EncryptedRatio != 1 {
		t.Fatalf("restart log: %v stats: %+v", log, r.Stats())
	}
	r.Close()
	e.clock.Advance(time.Second)
	r = e.resolver(enable)
	if r.infra.status(a, protoDoT) != encryptedUnknown || r.infra.status(a, protoDoQ) != encryptedOK {
		t.Fatal("incorrect negative expiry")
	}
	r.startProbe(a, "insecure.com.", protoDoT)
	waitFor(t, "second failure", func() bool { return r.infra.status(a, protoDoT) == encryptedFailed })
	r.Close()
	e.clock.Advance(59 * time.Second)
	r = e.resolver(enable)
	if r.infra.status(a, protoDoT) != encryptedFailed {
		t.Fatal("lost failure count after restart")
	}
	e.clock.Advance(time.Second)
	if r.infra.status(a, protoDoT) != encryptedUnknown {
		t.Fatal("backoff extended by restart")
	}
	r.Close()
	e.clock.Advance(72*time.Hour - 90*time.Second)
	r = e.resolver(enable)
	if r.infra.status(a, protoDoQ) != encryptedUnknown {
		t.Fatal("positive expiry extended by restart")
	}
}

func TestEncryptedCacheIsolation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "encrypted.json")
	e := newTestEnv(t)
	setFile := func(o *Opts) { o.EncryptedCacheFile = path }
	a := netip.MustParseAddr(addrInsecure)
	r := e.resolver(setFile)
	r.infra.setEncrypted(r.infra.get(a), protoDoT, true, 0)
	r.Close()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("cache created with encryption off: %v", err)
	}
	if err := os.WriteFile(path, []byte("unrelated data"), 0600); err != nil {
		t.Fatal(err)
	}
	r = e.resolver(setFile, dotOn)
	r.infra.setEncrypted(r.infra.get(a), protoDoT, true, 0)
	r.Close()
	if data, err := os.ReadFile(path); err != nil || string(data) != "unrelated data" {
		t.Fatalf("unexpected overwrite: %q %v", data, err)
	}
	opts := e.opts()
	setFile(&opts)
	dotOn(&opts)
	opts.LocalRootFile = path
	if r, err := New(opts); err == nil {
		r.Close()
		t.Fatal("overlapping paths accepted")
	}
}

func TestEncryptedCacheSweep(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.json")
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv(t)
		a := netip.MustParseAddr(addrInsecure)
		r := e.resolver(encryptedOn, func(o *Opts) { o.EncryptedCacheFile = path })
		synctest.Wait()
		r.infra.setEncrypted(r.infra.get(a), protoDoQ, true, 0)
		r.infra.setEncrypted(r.infra.get(a), protoDoT, false, 0)
		time.Sleep(cacheSweepInterval + time.Second)
		synctest.Wait()
		in := newInfra(e.clock.Now)
		if err := in.loadEncryptedCache(path); err != nil || in.status(a, protoDoQ) != encryptedOK || in.status(a, protoDoT) != encryptedFailed {
			t.Fatalf("periodic save: %v", err)
		}
		dot := e.resolver(dotOn, func(o *Opts) { o.EncryptedCacheFile = path })
		if plan := dot.infra.plan(a); plan.ready[0].proto != protoUDP || plan.probe[0] != protoUDP {
			t.Fatalf("disabled DoQ used or failed DoT reprobed: %+v", plan)
		}
	})
}

func TestEncryptedLegacyCache(t *testing.T) {
	e := newTestEnv(t)
	path := filepath.Join(t.TempDir(), "legacy.json")
	until := e.clock.Now().Add(24*time.Hour - 20*time.Second).UTC().Format(time.RFC3339Nano)
	data := fmt.Sprintf(`{"format":"mosdns-x/encrypted-authorities/v1","servers":[{"addr":"%s","protocol":"dot","ok":false,"until":"%s"}]}`, addrInsecure, until)
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	r := e.resolver(dotOn, func(o *Opts) { o.EncryptedCacheFile = path })
	a := netip.MustParseAddr(addrInsecure)
	if r.infra.status(a, protoDoT) != encryptedFailed {
		t.Fatal("legacy cooldown lost")
	}
	e.clock.Advance(10 * time.Second)
	if r.infra.status(a, protoDoT) != encryptedUnknown {
		t.Fatal("retained legacy one-day cooldown")
	}
}

func TestEncryptedCacheFirstFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "encrypted.json")
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv(t)
		s := e.net.server(addrInsecure)
		s.doq = true
		start := func() *Resolver {
			return e.resolver(func(o *Opts) {
				o.OpportunisticDoQ = true
				o.EncryptedCacheFile = path
			})
		}
		r := start()
		resolve(t, r, query("www.insecure.com.", dns.TypeA, false))
		synctest.Wait()
		s.doqBreak = true
		resolve(t, r, query("first.insecure.com.", dns.TypeA, false))
		r.Close()
		r = start()
		resolve(t, r, query("second.insecure.com.", dns.TypeA, false))
		e.clock.Advance(59 * time.Second)
		resolve(t, r, query("early.insecure.com.", dns.TypeA, false))
		if stats := r.Stats(); stats.DoQQueries != 1 || stats.PlaintextFallbacks != 1 {
			t.Fatalf("first failure lost across restart: %+v", stats)
		}
		s.doqBreak = false
		e.clock.Advance(time.Second)
		resolve(t, r, query("probe.insecure.com.", dns.TypeA, false))
		synctest.Wait()
		resolve(t, r, query("recovered.insecure.com.", dns.TypeA, false))
		if stats := r.Stats(); stats.DoQProbeSuccesses != 1 || stats.DoQSuccesses != 1 {
			t.Fatalf("failed to recover: %+v", stats)
		}
	})
}
