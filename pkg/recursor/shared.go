package recursor

import (
	"context"
	"net/netip"
	"sync/atomic"

	"github.com/miekg/dns"
)

type exchangeKey struct {
	addr       netip.Addr
	zone       string
	question   dns.Question
	edns       bool
	ecs        string
	background bool
}

type pendingCall[T any] struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	result  *T
	err     error
}

type pendingGroup[K comparable, T any] struct {
	calls  map[K]*pendingCall[T]
	active atomic.Int64
	joined atomic.Uint64
	limit  int64
}

func (g *pendingGroup[K, T]) busy() bool {
	return g.active.Load()*4 >= g.limit*3
}

func (g *pendingGroup[K, T]) reserve() bool {
	for {
		n := g.active.Load()
		if n >= g.limit {
			return false
		}
		if g.active.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

func (r *Resolver) busy() bool {
	return r.pending.busy() || r.exchanges.busy()
}

func (g *pendingGroup[K, T]) join(ctx context.Context, r *Resolver, key K, prime bool, resolve func(context.Context) (*T, error)) (*T, bool, error) {
	r.pendingMu.Lock()
	if r.ctx.Err() != nil {
		r.pendingMu.Unlock()
		return nil, false, errClosed
	}
	if err := ctx.Err(); err != nil {
		r.pendingMu.Unlock()
		return nil, false, err
	}
	call := g.calls[key]
	if call == nil {
		if !prime && !g.reserve() {
			r.pendingMu.Unlock()
			return nil, false, errOverloaded
		}
		if g.calls == nil {
			g.calls = make(map[K]*pendingCall[T])
		}
		shared, cancel := context.WithTimeout(r.ctx, sharedTimeout)
		call = &pendingCall[T]{done: make(chan struct{}), cancel: cancel}
		g.calls[key] = call
		r.wg.Add(1)
		go g.run(shared, r, key, call, prime, resolve)
	} else if !prime {
		if call.waiters >= maxWaiters {
			r.pendingMu.Unlock()
			return nil, false, errOverloaded
		}
		g.joined.Add(1)
	}
	call.waiters++
	r.pendingMu.Unlock()

	select {
	case <-ctx.Done():
		r.pendingMu.Lock()
		if g.calls[key] == call {
			call.waiters--
			if call.waiters == 0 {
				delete(g.calls, key)
				call.cancel()
			}
		}
		r.pendingMu.Unlock()
		return nil, false, ctx.Err()
	case <-call.done:
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		if r.ctx.Err() != nil {
			return nil, false, errClosed
		}
		return call.result, call.waiters > 1, call.err
	}
}

func (g *pendingGroup[K, T]) run(ctx context.Context, r *Resolver, key K, call *pendingCall[T], prime bool, resolve func(context.Context) (*T, error)) {
	defer r.wg.Done()
	defer call.cancel()
	defer func() {
		r.pendingMu.Lock()
		if g.calls[key] == call {
			delete(g.calls, key)
		}
		if !prime {
			g.active.Add(-1)
		}
		r.pendingMu.Unlock()
		close(call.done)
	}()
	defer r.recoverPanic(&call.err)
	if call.err = ctx.Err(); call.err == nil {
		call.result, call.err = resolve(ctx)
	}
}

func (r *Resolver) exchangeShared(ctx context.Context, st *reqShared, addr netip.Addr, sp *step, edns, ecs bool) (*dns.Msg, error) {
	if sp.direct {
		if !r.exchanges.reserve() {
			return nil, errOverloaded
		}
		defer r.exchanges.active.Add(-1)
		q := r.buildQuery(sp.qn, sp.qt, edns, ecs, sp.ecs)
		return r.exchangeOnce(ctx, addr, sp.zone, q)
	}
	key := exchangeKey{addr: addr, zone: sp.zone, question: dns.Question{Name: sp.qn, Qtype: sp.qt, Qclass: dns.ClassINET}, edns: edns, background: st.background}
	if ecs {
		key.ecs = ecsKey(sp.ecs)
	}
	m, shared, err := r.exchanges.join(ctx, r, key, false, func(shared context.Context) (*dns.Msg, error) {
		q := r.buildQuery(sp.qn, sp.qt, edns, ecs, sp.ecs)
		return r.exchangeOnce(shared, addr, sp.zone, q)
	})
	if err != nil {
		return nil, err
	}
	if shared {
		m = m.Copy()
	}
	return m, nil
}
