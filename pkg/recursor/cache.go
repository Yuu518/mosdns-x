package recursor

import (
	"hash/maphash"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/pmkol/mosdns-x/pkg/dnssec"
)

type secStatus uint32

const (
	secUnchecked secStatus = iota
	secSecure
	secInsecure
	secBogus
)

func (s secStatus) String() string {
	switch s {
	case secSecure:
		return "secure"
	case secInsecure:
		return "insecure"
	case secBogus:
		return "bogus"
	}
	return "unchecked"
}

func worse(a, b secStatus) secStatus {
	if a > b {
		return a
	}
	return b
}

type trustLevel uint8

const (
	trustGlue trustLevel = iota + 1
	trustAuthority
	trustAnswer
)

const (
	maxCacheTTL        = 24 * time.Hour
	maxNegativeTTL     = time.Hour
	failureTTL         = 2 * time.Second
	bogusTTL           = 60 * time.Second
	cacheShards        = 64
	cacheSweepInterval = 30 * time.Second
	nsecZonesPerShard  = 64
	maxNSECPerZone     = 1024
)

type rrset struct {
	refs     atomic.Int32
	name     string
	rtype    uint16
	rrs      []dns.RR
	sigs     []*dns.RRSIG
	expire   time.Time
	prefetch time.Time
	trust    trustLevel
	zone     string
	server   netip.Addr
	ecsOK    bool
	scope    uint8
	proof    []*rrset
	synth    bool

	sec atomic.Uint32
	ede atomic.Uint32
}

func (s *rrset) status() (secStatus, uint16) {
	return secStatus(s.sec.Load()), uint16(s.ede.Load())
}

func (s *rrset) setStatus(sec secStatus, ede uint16) {
	s.ede.Store(uint32(ede))
	s.sec.Store(uint32(sec))
}

func (s *rrset) minTTL() uint32 {
	var ttl uint32
	first := true
	for _, rr := range s.rrs {
		if t := rr.Header().Ttl; first || t < ttl {
			ttl = t
			first = false
		}
	}
	for _, sig := range s.sigs {
		if t := sig.OrigTtl; t < ttl {
			ttl = t
		}
	}
	return ttl
}

type negative struct {
	name     string
	qtype    uint16
	rcode    int
	soa      *rrset
	proof    []*rrset
	expire   time.Time
	prefetch time.Time
	zone     string
	server   netip.Addr
	ecsOK    bool
	scope    uint8

	sec atomic.Uint32
	ede atomic.Uint32
}

func (n *negative) status() (secStatus, uint16) {
	return secStatus(n.sec.Load()), uint16(n.ede.Load())
}

func (n *negative) setStatus(sec secStatus, ede uint16) {
	n.ede.Store(uint32(ede))
	n.sec.Store(uint32(sec))
}

type failureEntry struct {
	err    error
	expire time.Time
}

type bogusEntry struct {
	ede    uint16
	expire time.Time
}

type zoneSec struct {
	keySet *rrset
	zone   string
	status secStatus
	keys   []*dns.DNSKEY
	expire time.Time
	ede    uint16
}

type nsecEntry struct {
	name string
	set  *rrset
}

type nsecZone struct {
	mem     *cacheMemory
	zone    string
	mu      sync.Mutex
	soa     *rrset
	entries []nsecEntry
}

type cache struct {
	mem      cacheMemory
	now      func() time.Time
	seed     maphash.Seed
	writes   [cacheShards]sync.Mutex
	sets     *cacheTable[*rrset]
	parent   *cacheTable[*rrset]
	negs     *cacheTable[*negative]
	failures *cacheTable[*failureEntry]
	bogus    *cacheTable[*bogusEntry]
	keys     *cacheTable[*zoneSec]
	nsecMu   sync.Mutex
	nsecs    *cacheTable[*nsecZone]
}

func newCache(size int, now func() time.Time) *cache {
	per := size / cacheShards
	if per < 16 {
		per = 16
	}
	negPer := per / 4
	if negPer < 16 {
		negPer = 16
	}
	c := &cache{now: now, seed: maphash.MakeSeed()}
	c.sets = newTable[*rrset](&c.mem, per)
	c.parent = newTable[*rrset](&c.mem, negPer)
	c.negs = newTable[*negative](&c.mem, negPer)
	c.failures = newTable[*failureEntry](&c.mem, min(negPer, 64))
	c.bogus = newTable[*bogusEntry](&c.mem, negPer)
	c.keys = newTable[*zoneSec](&c.mem, negPer)
	c.nsecs = newTable[*nsecZone](&c.mem, nsecZonesPerShard)
	return c
}

func (r *Resolver) startCacheCleanup() {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		t := time.NewTicker(cacheSweepInterval / cacheShards)
		defer t.Stop()
		for i := 0; ; i = (i + 1) % cacheShards {
			select {
			case <-r.ctx.Done():
				return
			case <-t.C:
				r.cache.cleanShard(i)
				r.infra.cleanShard(i)
				if i == cacheShards-1 {
					r.saveEncryptedCache()
				}
			}
		}
	}()
}

func (c *cache) cleanShard(i int) {
	now := c.now()
	expired := func(_ string, s *rrset) bool { return !now.Before(s.expire) }
	c.sets.TryCleanShard(i, expired)
	c.parent.TryCleanShard(i, expired)
	c.negs.TryCleanShard(i, func(_ string, n *negative) bool { return !now.Before(n.expire) })
	c.failures.TryCleanShard(i, func(_ string, f *failureEntry) bool { return !now.Before(f.expire) })
	c.bogus.TryCleanShard(i, func(_ string, b *bogusEntry) bool { return !now.Before(b.expire) })
	c.keys.TryCleanShard(i, func(_ string, z *zoneSec) bool { return !now.Before(z.expire) })

	zones := make([]*nsecZone, 0, nsecZonesPerShard)
	c.nsecs.TryCleanShard(i, func(_ string, z *nsecZone) bool {
		zones = append(zones, z)
		return false
	})
	for _, z := range zones {
		z.tryClean(now)
	}
}

func delEntry[V comparable](entries *cacheTable[V], key string, value V) {
	entries.DelIf(key, func(current V) bool { return current == value })
}

func (c *cache) putParent(s *rrset) {
	c.parent.Add(setKey(s.name, s.rtype), s)
}

func (c *cache) getParent(name string, t uint16) *rrset {
	k := setKey(name, t)
	s, ok := c.parent.Get(k)
	if !ok {
		return nil
	}
	if !c.now().Before(s.expire) {
		delEntry(c.parent, k, s)
		return nil
	}
	return s
}

func (c *cache) getNX(name string) *negative {
	return c.getNegativeEntry(nxKey(name))
}

func (c *cache) getNegativeEntry(k string) *negative {
	n, ok := c.negs.Get(k)
	if !ok {
		return nil
	}
	if !c.now().Before(n.expire) {
		delEntry(c.negs, k, n)
		return nil
	}
	return n
}

func (c *cache) addNSECs(zone string, soa *rrset, sets []*rrset) {
	c.nsecMu.Lock()
	z, ok := c.nsecs.Get(zone)
	if !ok {
		z = &nsecZone{zone: zone}
		c.nsecs.Add(zone, z)
	}
	c.nsecMu.Unlock()
	defer c.mem.trim()
	now := c.now()
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.soa == nil || soa.expire.After(z.soa.expire) {
		z.replaceSet(&z.soa, soa)
	}
	for _, s := range sets {
		for _, rr := range s.rrs {
			if n, ok := rr.(*dns.NSEC); ok {
				z.insert(nsecEntry{name: n.Hdr.Name, set: s}, now)
			}
		}
	}
}

func (z *nsecZone) tryClean(now time.Time) {
	if !z.mu.TryLock() {
		return
	}
	defer z.mu.Unlock()
	if z.soa != nil && !now.Before(z.soa.expire) {
		z.replaceSet(&z.soa, nil)
	}
	for i := range z.entries {
		e := &z.entries[i]
		if e.set != nil && !now.Before(e.set.expire) {
			z.replaceSet(&e.set, nil)
		}
	}
}

func (z *nsecZone) search(name string) int {
	return sort.Search(len(z.entries), func(i int) bool {
		return dnssec.CompareNames(z.entries[i].name, name) > 0
	}) - 1
}

func (z *nsecZone) insert(e nsecEntry, now time.Time) {
	i := z.search(e.name)
	if i >= 0 && dnssec.EqualNames(z.entries[i].name, e.name) {
		z.replaceSet(&z.entries[i].set, e.set)
		return
	}
	if len(z.entries) >= maxNSECPerZone {
		z.entries = slices.DeleteFunc(z.entries, func(x nsecEntry) bool {
			if x.set == nil || !now.Before(x.set.expire) {
				z.removeEntry(x)
				return true
			}
			return false
		})
		if len(z.entries) >= maxNSECPerZone {
			z.removeEntry(z.entries[0])
			z.entries = slices.Delete(z.entries, 0, 1)
		}
		i = z.search(e.name)
	}
	z.entries = append(z.entries, nsecEntry{})
	copy(z.entries[i+2:], z.entries[i+1:])
	z.entries[i+1] = e
	if z.mem != nil {
		z.mem.bytes.Add(e.adjust(1))
	}
}

func (z *nsecZone) prev(name string, now time.Time) (*dns.NSEC, *rrset) {
	i := z.search(name)
	if i < 0 {
		return nil, nil
	}
	e := z.entries[i]
	if e.set == nil || !now.Before(e.set.expire) {
		return nil, nil
	}
	for j := len(e.set.rrs) - 1; j >= 0; j-- {
		if n, ok := e.set.rrs[j].(*dns.NSEC); ok && n.Hdr.Name == e.name {
			return n, e.set
		}
	}
	return nil, nil
}

func (c *cache) nsecZoneFor(name string) *nsecZone {
	for n := name; ; n = dnssec.ParentName(n) {
		if z, ok := c.nsecs.Get(n); ok {
			return z
		}
		if n == "." {
			return nil
		}
	}
}

func sigExpiry(sigs []*dns.RRSIG, now time.Time) (time.Time, bool) {
	var out time.Time
	found := false
	t := uint32(now.Unix())
	for _, sig := range sigs {
		d := int32(sig.Expiration - t)
		if d <= 0 {
			continue
		}
		e := now.Add(time.Duration(d) * time.Second)
		if !found || e.Before(out) {
			out, found = e, true
		}
	}
	return out, found
}

func prefetchAt(now, expire time.Time) time.Time {
	return expire.Add(-expire.Sub(now) / 10)
}

func setKey(name string, t uint16) string {
	return name + "|" + strconv.Itoa(int(t))
}

func nxKey(name string) string {
	return name + "|nx"
}

func (c *cache) getSet(name string, t uint16, minTrust trustLevel) *rrset {
	return c.getSetByKey(setKey(name, t), minTrust)
}

func (c *cache) getSetByKey(k string, minTrust trustLevel) *rrset {
	s, ok := c.sets.Get(k)
	if !ok {
		return nil
	}
	if !c.now().Before(s.expire) {
		delEntry(c.sets, k, s)
		return nil
	}
	if s.trust < minTrust {
		return nil
	}
	return s
}

func (c *cache) discardRefresh(previous *lookupResult, ecsOK bool) {
	if n := previous.neg; n != nil {
		if !ecsOK && n.ecsOK {
			return
		}
		c.delNeg(n)
		if len(n.proof) > 0 {
			if z, ok := c.nsecs.Get(n.zone); ok {
				z.mu.Lock()
				for _, p := range n.proof {
					if i := z.search(p.name); i >= 0 && z.entries[i].set == p {
						z.replaceSet(&z.entries[i].set, nil)
					}
				}
				z.mu.Unlock()
			}
		}
		return
	}
	s := previous.sets[0]
	if ecsOK || !s.ecsOK {
		delEntry(c.sets, setKey(s.name, s.rtype), s)
	}
}

func (c *cache) lockName(name string) *sync.Mutex {
	mu := &c.writes[maphash.String(c.seed, name)%cacheShards]
	mu.Lock()
	return mu
}

func (c *cache) storeResult(name string, qtype uint16, res, previous *lookupResult) {
	mu := c.lockName(name)
	defer mu.Unlock()
	if previous != nil {
		if n := previous.neg; n != nil {
			if old, _ := c.negs.Get(n.cacheKey()); old != n {
				return
			}
		} else {
			s := previous.sets[0]
			if old, _ := c.sets.Get(setKey(s.name, s.rtype)); old != s {
				return
			}
		}
	}
	now := c.now()
	k := setKey(name, qtype)
	if n := res.neg; n != nil {
		if n.scope != 0 || n.soa == nil {
			return
		}
		if !now.Before(n.expire) {
			if previous != nil {
				soa := n.soa.rrs[0].(*dns.SOA)
				if soa.Minttl == 0 || n.soa.minTTL() == 0 {
					c.discardRefresh(previous, n.ecsOK)
				}
			}
			return
		}
		c.putNeg(n)
		if previous != nil {
			c.discardRefresh(previous, n.ecsOK)
		}
		c.sets.DelIf(k, func(s *rrset) bool { return s.trust == trustAnswer && (n.ecsOK || !s.ecsOK) })
		if n.rcode == dns.RcodeNameError {
			c.negs.DelIf(k, func(old *negative) bool { return n.ecsOK || !old.ecsOK })
		} else {
			c.negs.DelIf(nxKey(name), func(old *negative) bool { return n.ecsOK || !old.ecsOK })
		}
		return
	}
	for _, s := range res.sets {
		if s.scope != 0 {
			continue
		}
		if !now.Before(s.expire) {
			if previous != nil && s.name == name && s.minTTL() == 0 {
				c.discardRefresh(previous, s.ecsOK)
			}
			continue
		}
		if !s.synth {
			c.putSet(s)
		}
		if s.name != name {
			continue
		}
		if previous != nil {
			c.discardRefresh(previous, s.ecsOK)
		}
		conflicts := func(n *negative) bool { return s.ecsOK || !n.ecsOK }
		c.negs.DelIf(nxKey(name), conflicts)
		c.negs.DelIf(k, conflicts)
		if s.rtype != qtype {
			c.negs.DelIf(setKey(name, s.rtype), conflicts)
		}
	}
}

func (c *cache) putSet(s *rrset) {
	c.sets.AddIf(setKey(s.name, s.rtype), s, func(old *rrset) bool {
		return old.trust <= s.trust || !c.now().Before(old.expire)
	})
}

func (c *cache) delSet(name string, t uint16) {
	c.sets.Del(setKey(name, t))
}

func (c *cache) getNeg(name string, t uint16) *negative {
	return c.getNegByKey(name, setKey(name, t))
}

func (c *cache) getNegByKey(name, k string) *negative {
	if n := c.getNX(name); n != nil {
		return n
	}
	return c.getNegativeEntry(k)
}

func (n *negative) cacheKey() string {
	if n.rcode == dns.RcodeNameError {
		return nxKey(n.name)
	}
	return setKey(n.name, n.qtype)
}

func (c *cache) putNeg(n *negative) {
	c.negs.Add(n.cacheKey(), n)
}

func (c *cache) delNeg(n *negative) {
	delEntry(c.negs, n.cacheKey(), n)
}

func (c *cache) getFailure(key string) error {
	f, ok := c.failures.Get(key)
	if !ok {
		return nil
	}
	if !c.now().Before(f.expire) {
		delEntry(c.failures, key, f)
		return nil
	}
	return f.err
}

func (c *cache) getBogus(name string, t uint16) *bogusEntry {
	k := setKey(name, t)
	b, ok := c.bogus.Get(k)
	if !ok {
		return nil
	}
	if !c.now().Before(b.expire) {
		delEntry(c.bogus, k, b)
		return nil
	}
	return b
}

func (c *cache) putBogus(name string, t uint16, ede uint16) {
	c.bogus.Add(setKey(name, t), &bogusEntry{ede: ede, expire: c.now().Add(bogusTTL)})
}

func (c *cache) getKeys(zone string) *zoneSec {
	z, ok := c.keys.Get(zone)
	if !ok {
		return nil
	}
	if !c.now().Before(z.expire) {
		delEntry(c.keys, zone, z)
		return nil
	}
	return z
}

func (c *cache) putKeys(name string, z *zoneSec) {
	c.keys.Add(name, z)
}

func (c *cache) delKeys(name string) {
	c.keys.Del(name)
}

func (c *cache) len() int {
	return int(c.sets.count.Load() + c.negs.count.Load())
}

func capTTL(ttl uint32, max time.Duration) time.Duration {
	d := time.Duration(ttl) * time.Second
	if d > max {
		d = max
	}
	return d
}

func (c *cache) remaining(expire time.Time) uint32 {
	d := expire.Sub(c.now())
	if d <= 0 {
		return 0
	}
	return uint32((d + time.Second - 1) / time.Second)
}
