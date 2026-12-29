package recursor

import (
	"context"
	"net/netip"
	"sync/atomic"
	"time"
)

type encryptedState uint8

const (
	encryptedUnknown encryptedState = iota
	encryptedOK
	encryptedFailed
)

var encryptedBackoff = [...]time.Duration{
	30 * time.Second,
	time.Minute,
	5 * time.Minute,
	15 * time.Minute,
	time.Hour,
	6 * time.Hour,
	24 * time.Hour,
}

type encryptedCounters struct {
	queries      atomic.Uint64
	success      atomic.Uint64
	probes       atomic.Uint64
	probeSuccess atomic.Uint64
}

func (r *Resolver) encryptedCounters(p proto) *encryptedCounters {
	if p == protoDoQ {
		return &r.doq
	}
	return &r.dot
}

type encryptedTransport struct {
	state      encryptedState
	fails      int
	generation uint64
	until      time.Time
	probing    bool
	rttStats
}

type transportChoice struct {
	generation uint64
	proto      proto
	timeout    time.Duration
	rtt        time.Duration
	measured   bool
}

type transportPlan struct {
	ready [2]transportChoice
	probe [2]proto
}

func (s *serverInfo) transport(p proto) *encryptedTransport {
	if s.encrypted == nil {
		s.encrypted = new([2]encryptedTransport)
	}
	return &s.encrypted[p-protoDoT]
}

func (t *encryptedTransport) status(now time.Time) encryptedState {
	if !now.Before(t.until) {
		return encryptedUnknown
	}
	return t.state
}

func (s *serverInfo) plan(protocols []proto, now time.Time) transportPlan {
	var plan transportPlan
	n := 0
	for i, p := range protocols {
		t := s.transport(p)
		switch t.status(now) {
		case encryptedUnknown:
			if !t.probing {
				plan.probe[i] = p
			}
		case encryptedOK:
			c := transportChoice{proto: p, generation: t.generation, timeout: 1500 * time.Millisecond, rtt: unknownRTT}
			if !t.lastSample.IsZero() && now.Sub(t.lastSample) < rttLifetime {
				c.rtt = t.srtt + 4*t.rttvar
				if t.samples > 0 {
					c.measured = true
					c.timeout = 2 * t.calcRTO()
				}
			}
			plan.ready[n] = c
			n++
		}
	}
	if n == 2 {
		a, b := plan.ready[0], plan.ready[1]
		if b.rtt < a.rtt && (a.measured && b.measured || a.rtt-b.rtt > encryptedPreference) {
			plan.ready[0], plan.ready[1] = b, a
		}
	}
	return plan
}

func (in *infra) plan(addr netip.Addr) transportPlan {
	s := in.get(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.plan(in.protocols, in.now())
}

func (in *infra) encryptedSuccess(addr netip.Addr, p proto, key retryKey, rtt time.Duration) {
	s := in.get(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.transport(p)
	if t.state == encryptedOK {
		t.observe(rtt, in.now())
		t.generation++
		if t.fails != 0 {
			t.fails = 0
			in.encryptedDirty.Store(true)
		}
	}
	delete(s.retries, key)
}

func (in *infra) encryptedFailure(addr netip.Addr, choice transportChoice) {
	s := in.get(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.transport(choice.proto)
	if t.generation != choice.generation || t.state != encryptedOK {
		return
	}
	t.fail(in.now())
	in.encryptedDirty.Store(true)
}

func (t *encryptedTransport) retain(now time.Time) bool {
	return now.Before(t.until) || t.state == encryptedFailed && now.Sub(t.until) < encryptedRetryHistory
}

func (t *encryptedTransport) fail(now time.Time) {
	t.generation++
	if !t.retain(now) {
		t.fails = 0
	}
	t.fails = min(t.fails+1, len(encryptedBackoff))
	if t.fails == 1 && t.status(now) == encryptedOK {
		return
	}
	t.state = encryptedFailed
	t.until = now.Add(encryptedBackoff[t.fails-1])
}

func (in *infra) setEncrypted(s *serverInfo, p proto, ok bool, probeRTT time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.transport(p)
	now := in.now()
	if ok {
		*t = encryptedTransport{state: encryptedOK, until: now.Add(encryptedOKDuration), generation: t.generation + 1}
		t.srtt = probeRTT
		t.lastSample = now
	} else {
		t.fail(now)
	}
	in.encryptedDirty.Store(true)
}

func (r *Resolver) startProbe(addr netip.Addr, zone string, p proto) {
	if r.busy() {
		return
	}
	s := r.infra.get(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.transport(p)
	if t.status(r.now()) != encryptedUnknown || t.probing {
		return
	}
	select {
	case r.probeSem <- struct{}{}:
	default:
		return
	}
	r.pendingMu.Lock()
	if r.ctx.Err() != nil {
		r.pendingMu.Unlock()
		<-r.probeSem
		return
	}
	t.probing = true
	r.wg.Add(1)
	r.pendingMu.Unlock()
	go func() {
		defer r.wg.Done()
		defer func() { <-r.probeSem }()
		defer func() { s.mu.Lock(); t.probing = false; s.mu.Unlock() }()
		defer r.recoverPanic(nil)
		ctx, cancel := context.WithTimeout(r.ctx, probeTimeout)
		defer cancel()
		metrics := r.encryptedCounters(p)
		metrics.probes.Add(1)
		start := time.Now()
		err := probeAuthority(ctx, r.ex, addr, zone, p)
		if r.ctx.Err() != nil {
			return
		}
		if err == nil {
			metrics.probeSuccess.Add(1)
		}
		r.infra.setEncrypted(s, p, err == nil, time.Since(start))
	}()
}
