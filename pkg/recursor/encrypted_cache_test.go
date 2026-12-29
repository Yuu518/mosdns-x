package recursor

import (
	"bytes"
	"context"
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
	e.clock.Advance(23 * time.Hour)
	e.net.reset()
	r = e.resolver(enable)
	if _, err := r.exchangeOnce(context.Background(), a, "insecure.com.", query("www.insecure.com.", dns.TypeA, false)); err != nil {
		t.Fatal(err)
	}
	if log := e.net.queries(); len(log) != 1 || log[0].proto != protoDoQ || r.infra.status(a, protoDoT) != encryptedFailed || r.Stats().EncryptedRatio != 1 {
		t.Fatalf("restart log: %v stats: %+v", log, r.Stats())
	}
	r.Close()
	e.clock.Advance(time.Hour)
	r = e.resolver(enable)
	if r.infra.status(a, protoDoT) != encryptedUnknown || r.infra.status(a, protoDoQ) != encryptedOK {
		t.Fatal("incorrect negative expiry")
	}
	r.Close()
	e.clock.Advance(48 * time.Hour)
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
