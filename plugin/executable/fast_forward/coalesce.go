package fastforward

import (
	"context"
	"net"
	"slices"
	"time"

	"github.com/miekg/dns"

	"github.com/pmkol/mosdns-x/pkg/bundled_upstream"
	"github.com/pmkol/mosdns-x/pkg/dnsutils"
	"github.com/pmkol/mosdns-x/pkg/query_context"
)

const (
	defaultQueryTimeout = 10 * time.Second
	sharedQueryTimeout  = 30 * time.Second
)

type pendingQuery struct {
	done          chan struct{}
	cancel        context.CancelFunc
	callers       int
	roundDeadline time.Time
	lateWaiters   map[*query_context.Context]time.Time
	resp          *dns.Msg
	err           error
}

func canCoalesce(q *dns.Msg) bool {
	if q.Response || q.Opcode != dns.OpcodeQuery || len(q.Question) != 1 || len(q.Answer) != 0 || len(q.Ns) != 0 {
		return false
	}
	switch q.Question[0].Qtype {
	case dns.TypeAXFR, dns.TypeIXFR, dns.TypeTKEY, dns.TypeTSIG:
		return false
	}
	if len(q.Extra) == 0 {
		return true
	}
	if len(q.Extra) != 1 {
		return false
	}
	opt, ok := q.Extra[0].(*dns.OPT)
	return ok && dnsutils.GetEDNS0Option(opt, dns.EDNS0LLQ) == nil
}

func (f *fastForward) forward(ctx context.Context, qCtx *query_context.Context) (*dns.Msg, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.upstreamTotal.Add(float64(len(f.upstreamWrappers)))
	return bundled_upstream.ExchangeParallel(ctx, qCtx, f.upstreamWrappers, f.L())
}

func (f *fastForward) exchange(ctx context.Context, qCtx *query_context.Context) (*dns.Msg, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	q := qCtx.Q()
	if !canCoalesce(q) {
		f.mu.Lock()
		closed := f.pending == nil
		f.mu.Unlock()
		if closed {
			return nil, net.ErrClosed
		}
		return f.forward(ctx, qCtx)
	}
	key, err := dnsutils.GetMsgKey(q, 0)
	if err != nil {
		return nil, err
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		var cancel context.CancelFunc
		deadline = time.Now().Add(defaultQueryTimeout)
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}

	call, joined := f.joinQuery(key, qCtx, deadline)
	if call == nil {
		return nil, net.ErrClosed
	}
	if joined {
		f.coalescedTotal.Inc()
		f.waiters.Inc()
		defer f.waiters.Dec()
	}
	if err := f.waitQuery(ctx, key, call, qCtx); err != nil {
		return nil, err
	}
	if !time.Now().Before(deadline) {
		return nil, context.DeadlineExceeded
	}
	if call.err != nil || call.resp == nil {
		return nil, call.err
	}
	r := call.resp
	if call.callers > 1 {
		r = r.Copy()
		cloneOptionData(r)
	}
	r.Id = q.Id
	return r, nil
}

func (f *fastForward) joinQuery(key string, qCtx *query_context.Context, deadline time.Time) (*pendingQuery, bool) {
	f.mu.Lock()
	if f.pending == nil {
		f.mu.Unlock()
		return nil, false
	}
	call, joined := f.pending[key]
	var shared context.Context
	if !joined {
		var cancel context.CancelFunc
		shared, cancel = context.WithCancel(context.Background())
		call = &pendingQuery{done: make(chan struct{}), cancel: cancel, roundDeadline: time.Now().Add(sharedQueryTimeout)}
		f.pending[key] = call
	}
	call.callers++
	if deadline.After(call.roundDeadline) {
		if call.lateWaiters == nil {
			call.lateWaiters = make(map[*query_context.Context]time.Time)
		}
		call.lateWaiters[qCtx] = deadline
	}
	f.mu.Unlock()
	if !joined {
		sharedQuery := qCtx.CopyQuery()
		cloneOptionData(sharedQuery.Q())
		go f.runQuery(shared, key, call, sharedQuery)
	}
	return call, joined
}

func (f *fastForward) waitQuery(ctx context.Context, key string, call *pendingQuery, qCtx *query_context.Context) error {
	select {
	case <-ctx.Done():
		f.mu.Lock()
		if f.pending[key] == call {
			call.callers--
			delete(call.lateWaiters, qCtx)
			if call.callers == 0 {
				delete(f.pending, key)
				call.cancel()
			}
		}
		f.mu.Unlock()
		return ctx.Err()
	case <-call.done:
		return ctx.Err()
	}
}

func (call *pendingQuery) canRenew(now time.Time) bool {
	if now.Before(call.roundDeadline) {
		return false
	}
	for _, deadline := range call.lateWaiters {
		if deadline.After(now) {
			return true
		}
	}
	return false
}

func (f *fastForward) runQuery(ctx context.Context, key string, call *pendingQuery, qCtx *query_context.Context) {
	defer call.cancel()
	for {
		round, cancel := context.WithDeadline(ctx, call.roundDeadline)
		r, err := f.forward(round, qCtx)
		cancel()

		f.mu.Lock()
		if f.pending[key] != call {
			f.mu.Unlock()
			return
		}
		now := time.Now()
		if err != nil && call.canRenew(now) {
			call.roundDeadline = now.Add(sharedQueryTimeout)
			f.mu.Unlock()
			continue
		}
		delete(f.pending, key)
		call.resp, call.err = r, err
		close(call.done)
		f.mu.Unlock()
		return
	}
}

func (f *fastForward) closePending() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, call := range f.pending {
		call.cancel()
		call.err = net.ErrClosed
		close(call.done)
	}
	f.pending = nil
}

func cloneOptionData(m *dns.Msg) {
	opt := m.IsEdns0()
	if opt == nil {
		return
	}
	for _, option := range opt.Option {
		switch o := option.(type) {
		case *dns.EDNS0_SUBNET:
			o.Address = slices.Clone(o.Address)
		case *dns.EDNS0_DAU:
			o.AlgCode = slices.Clone(o.AlgCode)
		case *dns.EDNS0_DHU:
			o.AlgCode = slices.Clone(o.AlgCode)
		case *dns.EDNS0_N3U:
			o.AlgCode = slices.Clone(o.AlgCode)
		}
	}
}
