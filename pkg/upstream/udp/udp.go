/*
 * Copyright (C) 2020-2025, pmkol
 *
 * This file is part of mosdns.
 *
 * mosdns is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * mosdns is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package udp

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/pmkol/mosdns-x/pkg/dnsutils"
	"github.com/pmkol/mosdns-x/pkg/upstream/transport"
)

const (
	defaultBufSize = 65535
	pendingTTL     = 10 * time.Second
)

var bufPool = sync.Pool{
	New: func() interface{} {
		return make([]byte, defaultBufSize)
	},
}

type pendingEntry struct {
	ch          chan *dns.Msg
	err         error
	deadline    time.Time
	conn        net.Conn
	question    dns.Question
	hasQuestion bool
}

func (e *pendingEntry) matches(msg *dns.Msg) bool {
	if !e.hasQuestion || len(msg.Question) == 0 {
		return true
	}
	q := msg.Question[0]
	return q.Qtype == e.question.Qtype && q.Qclass == e.question.Qclass && strings.EqualFold(q.Name, e.question.Name)
}

type Upstream struct {
	dialFunc     func(ctx context.Context) (net.Conn, error)
	tcpTransport *transport.Transport

	mu         sync.Mutex
	conn       net.Conn
	connecting bool
	connDone   chan struct{}

	pendingMu sync.Mutex
	pending   map[uint16]*pendingEntry
	wakeup    chan struct{}

	writeMu sync.Mutex
	closed  int32
}

func NewUDPUpstream(dialFunc func(ctx context.Context) (net.Conn, error), tcpTransport *transport.Transport) (*Upstream, error) {
	if dialFunc == nil {
		return nil, errors.New("dialFunc required")
	}
	u := &Upstream{
		dialFunc:     dialFunc,
		tcpTransport: tcpTransport,
		pending:      make(map[uint16]*pendingEntry),
		wakeup:       make(chan struct{}, 1),
	}
	go u.pendingJanitor()
	return u, nil
}

func (u *Upstream) Close() error {
	if !atomic.CompareAndSwapInt32(&u.closed, 0, 1) {
		return nil
	}

	u.mu.Lock()
	if u.conn != nil {
		_ = u.conn.Close()
		u.conn = nil
	}
	u.mu.Unlock()

	if u.tcpTransport != nil {
		_ = u.tcpTransport.Close()
	}

	select {
	case u.wakeup <- struct{}{}:
	default:
	}

	u.pendingMu.Lock()
	old := u.pending
	u.pending = make(map[uint16]*pendingEntry)
	u.pendingMu.Unlock()

	for _, entry := range old {
		entry.err = net.ErrClosed
		select {
		case entry.ch <- nil:
		default:
		}
	}
	return nil
}

func (u *Upstream) ensureConn(ctx context.Context) error {
	for {
		u.mu.Lock()
		if atomic.LoadInt32(&u.closed) == 1 {
			u.mu.Unlock()
			return errors.New("udp upstream closed")
		}
		if u.conn != nil {
			u.mu.Unlock()
			return nil
		}
		if !u.connecting {
			u.connecting = true
			done := make(chan struct{})
			u.connDone = done
			u.mu.Unlock()

			defer func() {
				u.mu.Lock()
				u.connecting = false
				close(done)
				u.mu.Unlock()
			}()

			conn, err := u.dialFunc(ctx)
			if err != nil {
				return err
			}

			u.mu.Lock()
			if atomic.LoadInt32(&u.closed) == 1 {
				_ = conn.Close()
				u.mu.Unlock()
				return errors.New("udp upstream closed")
			}
			u.conn = conn
			u.mu.Unlock()

			go u.reader(conn)
			return nil
		}
		done := u.connDone
		u.mu.Unlock()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-done:
		}
	}
}

func (u *Upstream) reader(conn net.Conn) {
	b := bufPool.Get().([]byte)
	defer bufPool.Put(b)

	for {
		if atomic.LoadInt32(&u.closed) == 1 {
			return
		}

		n, err := conn.Read(b)
		if err != nil {
			u.handleConnClosed(conn, err)
			return
		}

		if n > 0 {
			msg := new(dns.Msg)
			if err := msg.Unpack(b[:n]); err == nil {
				u.deliver(msg)
			}
		}
	}
}

func (u *Upstream) handleConnClosed(conn net.Conn, err error) {
	u.mu.Lock()
	if u.conn == conn {
		_ = u.conn.Close()
		u.conn = nil
	}
	u.mu.Unlock()

	u.pendingMu.Lock()
	var failed []*pendingEntry
	for id, entry := range u.pending {
		if entry.conn == conn {
			delete(u.pending, id)
			failed = append(failed, entry)
		}
	}
	u.pendingMu.Unlock()

	for _, entry := range failed {
		entry.err = err
		select {
		case entry.ch <- nil:
		default:
		}
	}

	select {
	case u.wakeup <- struct{}{}:
	default:
	}
}

func (u *Upstream) claimID(q *dns.Msg, conn net.Conn, deadline time.Time) (uint16, *pendingEntry, error) {
	entry := &pendingEntry{
		ch:       make(chan *dns.Msg, 2),
		deadline: deadline,
		conn:     conn,
	}
	if len(q.Question) > 0 {
		entry.question = q.Question[0]
		entry.hasQuestion = true
	}

	start := uint16(rand.Uint32())
	u.pendingMu.Lock()
	defer u.pendingMu.Unlock()
	for i := 0; i < 65536; i++ {
		id := start + uint16(i)
		if _, exists := u.pending[id]; exists {
			continue
		}
		u.pending[id] = entry
		select {
		case u.wakeup <- struct{}{}:
		default:
		}
		return id, entry, nil
	}
	return 0, nil, errors.New("no free dns id available")
}

func (u *Upstream) deliver(msg *dns.Msg) {
	if !msg.Response {
		return
	}
	u.pendingMu.Lock()
	entry, ok := u.pending[msg.Id]
	if !ok || !entry.matches(msg) {
		u.pendingMu.Unlock()
		return
	}
	delete(u.pending, msg.Id)
	u.pendingMu.Unlock()

	select {
	case entry.ch <- msg:
	default:
	}
}

func (u *Upstream) unclaimID(id uint16, ch <-chan *dns.Msg) {
	u.pendingMu.Lock()
	if entry := u.pending[id]; entry == nil || entry.ch != ch {
		u.pendingMu.Unlock()
		return
	}
	delete(u.pending, id)
	u.pendingMu.Unlock()

	select {
	case u.wakeup <- struct{}{}:
	default:
	}
}

func (u *Upstream) ExchangeContext(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	if atomic.LoadInt32(&u.closed) == 1 {
		return nil, errors.New("udp upstream closed")
	}

	origID := q.Id
	if err := u.ensureConn(ctx); err != nil {
		return nil, err
	}

	u.mu.Lock()
	conn := u.conn
	u.mu.Unlock()
	if conn == nil {
		return nil, errors.New("udp connection closed")
	}

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(pendingTTL)
	}
	id, entry, err := u.claimID(q, conn, deadline)
	if err != nil {
		return nil, err
	}

	u.writeMu.Lock()
	_ = conn.SetWriteDeadline(deadline)
	cq := *q
	cq.Id = id
	_, err = dnsutils.WriteMsgToUDP(conn, &cq)
	_ = conn.SetWriteDeadline(time.Time{})
	u.writeMu.Unlock()

	if err != nil {
		u.unclaimID(id, entry.ch)
		u.mu.Lock()
		if u.conn == conn {
			u.conn = nil
		}
		u.mu.Unlock()
		_ = conn.Close()
		return nil, err
	}

	select {
	case resp := <-entry.ch:
		if resp == nil {
			if entry.err != nil {
				return nil, entry.err
			}
			return nil, errors.New("connection closed or read error")
		}
		if resp.Truncated {
			if u.tcpTransport == nil {
				return nil, errors.New("truncated response but tcpTransport is nil")
			}
			resp, err := u.tcpTransport.ExchangeContext(ctx, q)
			if err != nil {
				return nil, err
			}
			resp.Id = origID
			return resp, nil
		}
		resp.Id = origID
		return resp, nil
	case <-ctx.Done():
		u.unclaimID(id, entry.ch)
		return nil, ctx.Err()
	}
}

func (u *Upstream) pendingJanitor() {
	var timer *time.Timer
	for {
		if atomic.LoadInt32(&u.closed) == 1 {
			if timer != nil {
				timer.Stop()
			}
			return
		}

		var nextDeadline time.Time
		u.pendingMu.Lock()
		now := time.Now()
		for id, entry := range u.pending {
			if !now.Before(entry.deadline) {
				delete(u.pending, id)
				entry.err = context.DeadlineExceeded
				select {
				case entry.ch <- nil:
				default:
				}
			} else {
				if nextDeadline.IsZero() || entry.deadline.Before(nextDeadline) {
					nextDeadline = entry.deadline
				}
			}
		}
		u.pendingMu.Unlock()

		var ch <-chan time.Time
		if !nextDeadline.IsZero() {
			wait := time.Until(nextDeadline)
			if wait < 0 {
				wait = 0
			}
			if timer == nil {
				timer = time.NewTimer(wait)
			} else {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(wait)
			}
			ch = timer.C
		}

		select {
		case <-u.wakeup:
		case <-ch:
		}
	}
}
