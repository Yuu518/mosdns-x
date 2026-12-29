package recursive

import (
	"context"
	"fmt"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/pmkol/mosdns-x/coremain"
	"github.com/pmkol/mosdns-x/pkg/executable_seq"
	"github.com/pmkol/mosdns-x/pkg/query_context"
	"github.com/pmkol/mosdns-x/pkg/recursor"
	"github.com/pmkol/mosdns-x/pkg/upstream"
)

const PluginType = "recursive"

func init() {
	coremain.RegNewPluginFunc(PluginType, Init, func() interface{} { return new(Args) })
}

var _ coremain.ExecutablePlugin = (*recursive)(nil)

type Args struct {
	RootHints              string `yaml:"root_hints"`
	TrustAnchor            string `yaml:"trust_anchor"`
	DisableDNSSEC          bool   `yaml:"disable_dnssec"`
	DisableQNameMin        bool   `yaml:"disable_qname_min"`
	NoIPv4                 bool   `yaml:"no_ipv4"`
	NoIPv6                 bool   `yaml:"no_ipv6"`
	CacheSize              int    `yaml:"cache_size"`
	CacheMaxBytes          int64  `yaml:"cache_max_bytes"`
	MaxConcurrentQueries   int    `yaml:"max_concurrent_queries"`
	MaxConcurrentExchanges int    `yaml:"max_concurrent_exchanges"`
	LocalRoot              bool   `yaml:"local_root"`
	LocalRootSource        string `yaml:"local_root_source"`
	LocalRootFile          string `yaml:"local_root_file"`
	OpportunisticDoT       bool   `yaml:"opportunistic_dot"`
	OpportunisticDoQ       bool   `yaml:"opportunistic_doq"`
	EncryptedCacheFile     string `yaml:"encrypted_cache_file"`
	Prefetch               bool   `yaml:"prefetch"`
	PrefetchKey            bool   `yaml:"prefetch_key"`
	AutoTrustAnchor        string `yaml:"auto_trust_anchor_file"`
	Socks5                 string `yaml:"socks5"`
	S5Username             string `yaml:"s5_username"`
	S5Password             string `yaml:"s5_password"`
	SoMark                 int    `yaml:"so_mark"`
	BindToDevice           string `yaml:"bind_to_device"`
}

type recursive struct {
	*coremain.BP
	r *recursor.Resolver
}

func Init(bp *coremain.BP, args interface{}) (p coremain.Plugin, err error) {
	return newRecursive(bp, args.(*Args))
}

func newOpts(bp *coremain.BP, args *Args) (recursor.Opts, error) {
	opts := recursor.Opts{
		DisableDNSSEC:          args.DisableDNSSEC,
		DisableQNameMin:        args.DisableQNameMin,
		NoIPv4:                 args.NoIPv4,
		NoIPv6:                 args.NoIPv6,
		CacheSize:              args.CacheSize,
		CacheMaxBytes:          args.CacheMaxBytes,
		MaxConcurrentQueries:   args.MaxConcurrentQueries,
		MaxConcurrentExchanges: args.MaxConcurrentExchanges,
		LocalRoot:              args.LocalRoot,
		LocalRootSource:        args.LocalRootSource,
		LocalRootFile:          args.LocalRootFile,
		OpportunisticDoT:       args.OpportunisticDoT,
		OpportunisticDoQ:       args.OpportunisticDoQ,
		EncryptedCacheFile:     args.EncryptedCacheFile,
		Prefetch:               args.Prefetch,
		PrefetchKey:            args.PrefetchKey,
		AutoTrustFile:          args.AutoTrustAnchor,
		Logger:                 bp.L(),
	}
	if len(args.RootHints) > 0 {
		rrs, err := recursor.ReadRRFile(args.RootHints)
		if err != nil {
			return opts, fmt.Errorf("failed to load root hints, %w", err)
		}
		opts.RootHints = rrs
	}
	if len(args.TrustAnchor) > 0 {
		rrs, err := recursor.ReadRRFile(args.TrustAnchor)
		if err != nil {
			return opts, fmt.Errorf("failed to load trust anchor, %w", err)
		}
		opts.TrustAnchors = rrs
	}
	d, err := upstream.NewDialer(&upstream.Opt{
		Socks5:       args.Socks5,
		S5Username:   args.S5Username,
		S5Password:   args.S5Password,
		SoMark:       args.SoMark,
		BindToDevice: args.BindToDevice,
	})
	if err != nil {
		return opts, fmt.Errorf("failed to init dialer, %w", err)
	}
	opts.Dialer = d
	return opts, nil
}

func newRecursive(bp *coremain.BP, args *Args) (*recursive, error) {
	opts, err := newOpts(bp, args)
	if err != nil {
		return nil, err
	}
	r, err := recursor.New(opts)
	if err != nil {
		return nil, fmt.Errorf("failed to init resolver, %w", err)
	}
	p := &recursive{BP: bp, r: r}
	if bp.M() != nil {
		bp.GetMetricsReg().MustRegister(p.collectors()...)
	}
	return p, nil
}

func (p *recursive) collectors() []prometheus.Collector {
	counter := func(name, help string, f func(s recursor.Stats) uint64) prometheus.Collector {
		return prometheus.NewCounterFunc(prometheus.CounterOpts{Name: name, Help: help}, func() float64 {
			return float64(f(p.r.Stats()))
		})
	}
	gauge := func(name, help string, f func(s recursor.Stats) float64) prometheus.Collector {
		return prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: name, Help: help}, func() float64 {
			return f(p.r.Stats())
		})
	}
	return []prometheus.Collector{
		counter("query_total", "The total number of processed queries", func(s recursor.Stats) uint64 { return s.Queries }),
		counter("err_total", "The total number of queries that failed", func(s recursor.Stats) uint64 { return s.Errors }),
		counter("upstream_query_total", "The total number of queries sent to authoritative servers", func(s recursor.Stats) uint64 { return s.UpstreamQueries }),
		counter("coalesced_query_total", "The total number of client queries joined to an in-flight query", func(s recursor.Stats) uint64 { return s.CoalescedQueries }),
		counter("upstream_timeout_total", "The total number of authoritative exchanges that timed out", func(s recursor.Stats) uint64 { return s.UpstreamTimeouts }),
		counter("upstream_retry_total", "The total number of additional server attempts per iterative step, including hedges", func(s recursor.Stats) uint64 { return s.UpstreamRetries }),
		counter("hedged_query_total", "The total number of delayed parallel server attempts", func(s recursor.Stats) uint64 { return s.HedgedQueries }),
		counter("ipv4_fallback_total", "The total number of iterative steps answered over IPv4 after starting over IPv6", func(s recursor.Stats) uint64 { return s.IPv4Fallbacks }),
		counter("ipv6_fallback_total", "The total number of iterative steps answered over IPv6 after starting over IPv4", func(s recursor.Stats) uint64 { return s.IPv6Fallbacks }),
		counter("upstream_dot_query_total", "The total number of DoT query attempts excluding probes", func(s recursor.Stats) uint64 { return s.DoTQueries }),
		counter("upstream_doq_query_total", "The total number of DoQ query attempts excluding probes", func(s recursor.Stats) uint64 { return s.DoQQueries }),
		counter("upstream_dot_success_total", "The total number of usable DoT responses excluding probes", func(s recursor.Stats) uint64 { return s.DoTSuccesses }),
		counter("upstream_doq_success_total", "The total number of usable DoQ responses excluding probes", func(s recursor.Stats) uint64 { return s.DoQSuccesses }),
		counter("upstream_dot_probe_total", "The total number of authoritative DoT probes", func(s recursor.Stats) uint64 { return s.DoTProbes }),
		counter("upstream_doq_probe_total", "The total number of authoritative DoQ probes", func(s recursor.Stats) uint64 { return s.DoQProbes }),
		counter("upstream_dot_probe_success_total", "The total number of DoT probes with a valid authoritative SOA response", func(s recursor.Stats) uint64 { return s.DoTProbeSuccesses }),
		counter("upstream_doq_probe_success_total", "The total number of DoQ probes with a valid authoritative SOA response", func(s recursor.Stats) uint64 { return s.DoQProbeSuccesses }),
		counter("upstream_plaintext_fallback_total", "The total number of fallbacks to plaintext after encrypted attempts failed", func(s recursor.Stats) uint64 { return s.PlaintextFallbacks }),
		counter("upstream_response_total", "The total number of usable non-truncated upstream responses excluding probes", func(s recursor.Stats) uint64 { return s.UpstreamResponses }),
		gauge("upstream_encrypted_ratio", "Fraction of usable upstream responses received over DoT or DoQ since startup, excluding probes", func(s recursor.Stats) float64 { return s.EncryptedRatio }),
		counter("cache_hit_total", "The total number of lookups answered by the internal cache", func(s recursor.Stats) uint64 { return s.CacheHits }),
		counter("dnssec_secure_total", "The total number of answers validated as secure", func(s recursor.Stats) uint64 { return s.Secure }),
		counter("dnssec_insecure_total", "The total number of answers validated as insecure", func(s recursor.Stats) uint64 { return s.Insecure }),
		counter("dnssec_bogus_total", "The total number of answers validated as bogus", func(s recursor.Stats) uint64 { return s.Bogus }),
		counter("synthesized_negative_total", "The total number of negative answers synthesized from cached dnssec proofs", func(s recursor.Stats) uint64 { return s.Synthesized }),
		counter("prefetch_total", "The total number of cache entries refreshed in the background", func(s recursor.Stats) uint64 { return s.Prefetches }),
		counter("coalesced_exchange_total", "The total number of lookups joined to in-flight authoritative exchanges", func(s recursor.Stats) uint64 { return s.CoalescedExchanges }),
		counter("failure_cache_hit_total", "The total number of queries answered by the short-lived failure cache", func(s recursor.Stats) uint64 { return s.FailureCacheHits }),
		counter("overload_total", "The total number of client queries rejected at concurrency limits", func(s recursor.Stats) uint64 { return s.Overloaded }),
		counter("recovery_probe_total", "The total number of authoritative exchanges used to probe recovery", func(s recursor.Stats) uint64 { return s.RecoveryProbes }),
		counter("qname_min_cache_hit_total", "The total number of intermediate QNAME minimization queries skipped using cached data", func(s recursor.Stats) uint64 { return s.MinimizedHits }),
		counter("cache_eviction_total", "The total number of recursive cache entries evicted by capacity limits", func(s recursor.Stats) uint64 { return s.CacheEvictions }),
		gauge("cache_bytes", "Estimated bytes retained by the recursive DNS record caches", func(s recursor.Stats) float64 { return float64(s.CacheBytes) }),
		gauge("active_queries", "Current number of distinct recursive client queries in progress", func(s recursor.Stats) float64 { return float64(s.ActiveQueries) }),
		gauge("active_exchanges", "Current number of distinct authoritative exchanges in progress", func(s recursor.Stats) float64 { return float64(s.ActiveExchanges) }),
		gauge("cache_size", "Current internal cache size in entries", func(s recursor.Stats) float64 { return float64(s.CacheSize) }),
		gauge("local_root_serial", "Serial of the local root zone in use", func(s recursor.Stats) float64 { return float64(s.LocalRootSerial) }),
	}
}

func (p *recursive) Exec(ctx context.Context, qCtx *query_context.Context, next executable_seq.ExecutableChainNode) error {
	r, err := p.r.Resolve(ctx, qCtx.Q())
	if err != nil {
		return err
	}
	qCtx.SetResponse(r)
	return executable_seq.ExecChainNode(ctx, qCtx, next)
}

func (p *recursive) Close() error {
	return p.r.Close()
}
