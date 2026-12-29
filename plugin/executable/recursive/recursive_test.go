package recursive

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/pmkol/mosdns-x/coremain"
	"github.com/pmkol/mosdns-x/pkg/executable_seq"
	"github.com/pmkol/mosdns-x/pkg/query_context"
)

func TestArgsToOpts(t *testing.T) {
	dir := t.TempDir()
	hints := filepath.Join(dir, "hints")
	anchor := filepath.Join(dir, "anchor")
	os.WriteFile(hints, []byte(". 3600 NS a.example.\na.example. 3600 A 192.0.2.1\n"), 0o644)
	os.WriteFile(anchor, []byte(". 3600 DS 1 13 2 0000000000000000000000000000000000000000000000000000000000000000\n"), 0o644)
	args := &Args{
		RootHints:              hints,
		TrustAnchor:            anchor,
		DisableDNSSEC:          true,
		DisableQNameMin:        true,
		NoIPv6:                 true,
		CacheSize:              1024,
		CacheMaxBytes:          4194304,
		MaxConcurrentQueries:   128,
		MaxConcurrentExchanges: 256,
		LocalRoot:              true,
		LocalRootSource:        "/nonexistent/root.zone",
		LocalRootFile:          "root.zone",
		OpportunisticDoT:       true,
		OpportunisticDoQ:       true,
		EncryptedCacheFile:     "encrypted.json",
		SoMark:                 1,
		BindToDevice:           "eth0",
	}
	opts, err := newOpts(coremain.NewBP("test", PluginType, nil, nil), args)
	if err != nil {
		t.Fatal(err)
	}
	if len(opts.RootHints) != 2 || len(opts.TrustAnchors) != 1 {
		t.Fatalf("files not loaded: %d hints, %d anchors", len(opts.RootHints), len(opts.TrustAnchors))
	}
	if !opts.DisableDNSSEC || !opts.DisableQNameMin || !opts.NoIPv6 || opts.NoIPv4 || opts.CacheSize != 1024 ||
		opts.CacheMaxBytes != 4194304 || opts.MaxConcurrentQueries != 128 || opts.MaxConcurrentExchanges != 256 ||
		!opts.LocalRoot || opts.LocalRootSource != args.LocalRootSource || opts.LocalRootFile != "root.zone" ||
		!opts.OpportunisticDoT || !opts.OpportunisticDoQ || opts.EncryptedCacheFile != args.EncryptedCacheFile ||
		opts.Dialer == nil || opts.Logger == nil {
		t.Fatalf("unexpected opts %+v", opts)
	}

	if _, err := newOpts(coremain.NewBP("test", PluginType, nil, nil), &Args{RootHints: filepath.Join(dir, "missing")}); err == nil {
		t.Fatal("missing root hints file accepted")
	}
	if _, err := newRecursive(coremain.NewBP("test", PluginType, nil, nil), &Args{NoIPv4: true, NoIPv6: true}); err == nil {
		t.Fatal("disabling both address families accepted")
	}
}

func TestExec(t *testing.T) {
	p, err := newRecursive(coremain.NewBP("test", PluginType, nil, nil), &Args{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeAXFR)
	qCtx := query_context.NewContext(q, nil)
	want := new(dns.Msg)
	next := executable_seq.WrapExecutable(&executable_seq.DummyExecutable{WantR: want})
	if err := p.Exec(context.Background(), qCtx, next); err != nil {
		t.Fatal(err)
	}
	if qCtx.R() != want {
		t.Fatal("next node was not executed")
	}

	qCtx = query_context.NewContext(q, nil)
	if err := p.Exec(context.Background(), qCtx, nil); err != nil {
		t.Fatal(err)
	}
	if qCtx.R() == nil || qCtx.R().Rcode != dns.RcodeNotImplemented || qCtx.R().Id != q.Id {
		t.Fatalf("unexpected response %v", qCtx.R())
	}
}

func TestRecursiveMetrics(t *testing.T) {
	p, err := newRecursive(coremain.NewBP("test", PluginType, nil, nil), &Args{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(p.collectors()...)
	metrics, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	have := make(map[string]bool)
	for _, m := range metrics {
		have[m.GetName()] = true
	}
	for _, name := range []string{
		"coalesced_query_total", "upstream_timeout_total", "upstream_retry_total", "hedged_query_total", "ipv4_fallback_total", "ipv6_fallback_total",
		"upstream_dot_query_total", "upstream_doq_query_total", "upstream_dot_success_total", "upstream_doq_success_total",
		"upstream_dot_probe_total", "upstream_doq_probe_total", "upstream_dot_probe_success_total", "upstream_doq_probe_success_total",
		"upstream_plaintext_fallback_total", "upstream_response_total", "upstream_encrypted_ratio",
		"coalesced_exchange_total",
		"failure_cache_hit_total",
		"overload_total",
		"recovery_probe_total",
		"qname_min_cache_hit_total",
		"cache_eviction_total",
		"cache_bytes",
		"active_queries",
		"active_exchanges",
	} {
		if !have[name] {
			t.Errorf("missing metric %s", name)
		}
	}
}
