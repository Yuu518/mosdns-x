package recursor

import (
	"cmp"
	"hash/maphash"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/pmkol/mosdns-x/pkg/lru"
)

const (
	unknownRTT        = 376 * time.Millisecond
	unknownTimeout    = 600 * time.Millisecond
	minTimeout        = 300 * time.Millisecond
	maxTimeout        = 2 * time.Second
	rttBand           = 400 * time.Millisecond
	lameDuration      = 15 * time.Minute
	ednsDuration      = 15 * time.Minute
	maxEDNSZones      = 64
	maxLameZones      = 64
	maxRetryEntries   = 64
	rttLifetime       = 15 * time.Minute
	probeInterval     = 5 * time.Second
	backoffAfterFails = 4
	backoffDuration   = time.Minute
	dotOKDuration     = 3 * 24 * time.Hour
	dotFailDuration   = 24 * time.Hour
	infraSize         = 8192
)

type dotState uint8

const (
	dotUnknown dotState = iota
	dotOK
	dotFailed
)

type ednsState struct {
	works bool
	until time.Time
}

type retryKey struct {
	zone  string
	qtype uint16
}

type retryState struct {
	probeAt time.Time
	probing bool
	rto     time.Duration
	fails   int
	until   time.Time
}

type serverInfo struct {
	mu         sync.Mutex
	samples    int
	lastSample time.Time
	srtt       time.Duration
	rttvar     time.Duration
	retries    map[retryKey]retryState
	edns       map[string]ednsState
	noECSUntil map[string]time.Time
	lame       map[string]time.Time
	dot        dotState
	dotUntil   time.Time
	dotProbing bool
}

func (s *serverInfo) calcRTO() time.Duration {
	if s.samples == 0 {
		return unknownTimeout
	}
	return clampDuration(s.srtt+4*s.rttvar, minTimeout, maxTimeout)
}

func (s *serverInfo) retry(key retryKey, now time.Time) retryState {
	r, ok := s.retries[key]
	if ok && !now.Before(r.until) {
		delete(s.retries, key)
		return retryState{}
	}
	return r
}

func (s *serverInfo) selectionRTT(retry retryState) time.Duration {
	if retry.fails > 0 {
		return max(retry.rto, s.calcRTO()) + time.Duration(retry.fails)*rttBand
	}
	if s.samples == 0 {
		return unknownRTT
	}
	return s.srtt + 4*s.rttvar
}

type infraShard struct {
	mu      sync.Mutex
	servers *lru.LRU[netip.Addr, *serverInfo]
}

type infra struct {
	now    func() time.Time
	seed   maphash.Seed
	shards [cacheShards]infraShard
}

func newInfra(now func() time.Time) *infra {
	in := &infra{now: now, seed: maphash.MakeSeed()}
	for i := range in.shards {
		in.shards[i].servers = lru.NewLRU[netip.Addr, *serverInfo](infraSize/cacheShards, nil)
	}
	return in
}

func (in *infra) get(addr netip.Addr) *serverInfo {
	sh := &in.shards[maphash.Comparable(in.seed, addr)%cacheShards]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	s, ok := sh.servers.Get(addr)
	if !ok {
		s = &serverInfo{}
		sh.servers.Add(addr, s)
	}
	return s
}

func (s *serverInfo) cleanExpired(now time.Time) {
	for zone, until := range s.noECSUntil {
		if !now.Before(until) {
			delete(s.noECSUntil, zone)
		}
	}
	for qt, r := range s.retries {
		if !now.Before(r.until) {
			delete(s.retries, qt)
		}
	}
	for zone, until := range s.lame {
		if !now.Before(until) {
			delete(s.lame, zone)
		}
	}
	for zone, e := range s.edns {
		if !now.Before(e.until) {
			delete(s.edns, zone)
		}
	}
}

func (in *infra) cleanShard(i int) {
	sh := &in.shards[i]
	if !sh.mu.TryLock() {
		return
	}
	defer sh.mu.Unlock()
	now := in.now()
	sh.servers.Clean(func(_ netip.Addr, s *serverInfo) bool {
		if s.mu.TryLock() {
			s.cleanExpired(now)
			if len(s.retries) == 0 {
				s.retries = nil
			}
			if len(s.lame) == 0 {
				s.lame = nil
			}
			if len(s.noECSUntil) == 0 {
				s.noECSUntil = nil
			}
			if len(s.edns) == 0 {
				s.edns = nil
			}
			s.mu.Unlock()
		}
		return false
	})
}

func (in *infra) timeout(addr netip.Addr, zone string, qtype uint16) time.Duration {
	s := in.get(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.retries) > 0 {
		return max(s.calcRTO(), s.retry(retryKey{zone, qtype}, in.now()).rto)
	}
	return s.calcRTO()
}

func (in *infra) beginExchange(addr netip.Addr, key retryKey) (time.Duration, bool) {
	s := in.get(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := in.now()
	state := s.retry(key, now)
	if state.fails >= backoffAfterFails {
		if state.probing || now.Before(state.probeAt) {
			return 0, false
		}
		state.probing = true
		s.retries[key] = state
		return s.calcRTO(), true
	}
	return max(s.calcRTO(), state.rto), false
}

func (in *infra) endRecovery(addr netip.Addr, key retryKey, failed bool) {
	s := in.get(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	if state := s.retries[key]; state.probing {
		if failed {
			state.advance(in.now())
		}
		state.probing = false
		s.retries[key] = state
	}
}

func (in *infra) success(addr netip.Addr, zone string, qtype uint16, rtt time.Duration) {
	s := in.get(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := in.now()
	if s.samples == 0 || now.Sub(s.lastSample) >= rttLifetime {
		s.samples = 0
		s.srtt = rtt
		s.rttvar = rtt / 2
	} else {
		delta := rtt - s.srtt
		s.srtt += delta / 8
		if delta < 0 {
			delta = -delta
		}
		s.rttvar += (delta - s.rttvar) / 4
	}
	s.samples++
	s.lastSample = now
	delete(s.retries, retryKey{zone, qtype})
}

func (in *infra) failure(addr netip.Addr, zone string, qtype uint16, timeout time.Duration, timedOut bool) {
	s := in.get(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := in.now()
	key := retryKey{zone, qtype}
	state := s.retry(key, now)
	if !state.probing && (state.fails >= backoffAfterFails || timeout < state.rto) {
		return
	}
	if s.retries == nil {
		s.retries = make(map[retryKey]retryState)
	}
	if state.fails == 0 && len(s.retries) >= maxRetryEntries {
		s.cleanExpired(now)
		if len(s.retries) >= maxRetryEntries {
			return
		}
	}
	if timedOut {
		state.rto = max(state.rto, min(2*timeout, maxTimeout))
	}
	state.advance(now)
	s.retries[key] = state
}

func (state *retryState) advance(now time.Time) {
	state.fails++
	if state.fails >= backoffAfterFails {
		state.probing = false
		state.probeAt = now.Add(probeInterval << min(state.fails-backoffAfterFails, 3))
	}
	state.until = now.Add(backoffDuration)
}

func (in *infra) markLame(addr netip.Addr, zone string) {
	s := in.get(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lame == nil {
		s.lame = make(map[string]time.Time)
	}
	now := in.now()
	if len(s.lame) >= maxLameZones {
		s.cleanExpired(now)
		if _, ok := s.lame[zone]; !ok && len(s.lame) >= maxLameZones {
			return
		}
	}
	s.lame[zone] = now.Add(lameDuration)
}

func (in *infra) noEDNS(addr netip.Addr, zone string) bool {
	s := in.get(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.edns[zone]
	return ok && !e.works && in.now().Before(e.until)
}

func (in *infra) setEDNS(addr netip.Addr, zone string, works bool) {
	s := in.get(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := in.now()
	if e, ok := s.edns[zone]; ok && now.Before(e.until) && e.works {
		return
	}
	if s.edns == nil {
		s.edns = make(map[string]ednsState)
	}
	if len(s.edns) >= maxEDNSZones {
		s.cleanExpired(now)
		if _, ok := s.edns[zone]; !ok && len(s.edns) >= maxEDNSZones {
			return
		}
	}
	s.edns[zone] = ednsState{works: works, until: now.Add(ednsDuration)}
}

func (in *infra) setNoECS(addr netip.Addr, zone string) {
	s := in.get(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := in.now()
	if s.noECSUntil == nil {
		s.noECSUntil = make(map[string]time.Time)
	}
	if len(s.noECSUntil) >= maxEDNSZones {
		s.cleanExpired(now)
		if _, ok := s.noECSUntil[zone]; !ok && len(s.noECSUntil) >= maxEDNSZones {
			return
		}
	}
	s.noECSUntil[zone] = now.Add(ednsDuration)
}

func (in *infra) noECS(addr netip.Addr, zone string) bool {
	s := in.get(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	until, ok := s.noECSUntil[zone]
	return ok && in.now().Before(until)
}

func (in *infra) dotStatus(addr netip.Addr) dotState {
	s := in.get(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dot != dotUnknown && !in.now().Before(s.dotUntil) {
		s.dot = dotUnknown
	}
	return s.dot
}

func (in *infra) beginProbe(addr netip.Addr) bool {
	s := in.get(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dot != dotUnknown && !in.now().Before(s.dotUntil) {
		s.dot = dotUnknown
	}
	if s.dot != dotUnknown || s.dotProbing {
		return false
	}
	s.dotProbing = true
	return true
}

func (in *infra) endProbe(addr netip.Addr) {
	s := in.get(addr)
	s.mu.Lock()
	s.dotProbing = false
	s.mu.Unlock()
}

func (in *infra) setDoT(addr netip.Addr, ok bool) {
	s := in.get(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dotProbing = false
	if ok {
		s.dot = dotOK
		s.dotUntil = in.now().Add(dotOKDuration)
	} else {
		s.dot = dotFailed
		s.dotUntil = in.now().Add(dotFailDuration)
	}
}

type candidate struct {
	addr      netip.Addr
	rtt       time.Duration
	penalized bool
}

func (in *infra) pick(addrs []netip.Addr, zone string, qtype uint16, avoid map[netip.Addr]bool, n int) ([]netip.Addr, bool) {
	now := in.now()
	cands := make([]candidate, 0, len(addrs))
	for _, a := range addrs {
		s := in.get(a)
		s.mu.Lock()
		retry := s.retry(retryKey{zone, qtype}, now)
		if retry.fails >= backoffAfterFails && (retry.probing || now.Before(retry.probeAt)) {
			s.mu.Unlock()
			continue
		}
		if s.samples > 0 && now.Sub(s.lastSample) >= rttLifetime {
			s.samples = 0
		}
		c := candidate{addr: a, rtt: s.selectionRTT(retry), penalized: retry.fails >= backoffAfterFails}
		if t, ok := s.lame[zone]; ok && now.Before(t) {
			c.penalized = true
		}
		s.mu.Unlock()
		if avoid[a] {
			c.penalized = true
		}
		cands = append(cands, c)
	}
	rand.Shuffle(len(cands), func(i, j int) { cands[i], cands[j] = cands[j], cands[i] })
	slices.SortStableFunc(cands, func(a, b candidate) int {
		if a.penalized != b.penalized {
			if a.penalized {
				return 1
			}
			return -1
		}
		return cmp.Compare(a.rtt, b.rtt)
	})
	canRace := n >= 2 && len(cands) >= 2 && !cands[1].penalized
	if len(cands) > 1 && rand.IntN(16) == 0 {
		band := 1
		for band < len(cands) && cands[band].penalized == cands[0].penalized && cands[band].rtt-cands[0].rtt <= rttBand {
			band++
		}
		i := rand.IntN(band)
		cands[0], cands[i] = cands[i], cands[0]
	}
	out := addrs[:0]
	for _, c := range cands[:min(n, len(cands))] {
		out = append(out, c.addr)
	}
	return out, canRace
}
