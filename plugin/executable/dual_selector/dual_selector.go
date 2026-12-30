/*
 * Copyright (C) 2020-2022, IrineSistiana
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

package dual_selector

import (
	"context"
	"fmt"
	"time"

	"github.com/miekg/dns"
	"go.uber.org/zap"

	"github.com/pmkol/mosdns-x/coremain"
	"github.com/pmkol/mosdns-x/pkg/dnsutils"
	"github.com/pmkol/mosdns-x/pkg/executable_seq"
	"github.com/pmkol/mosdns-x/pkg/pool"
	"github.com/pmkol/mosdns-x/pkg/query_context"
)

const PluginType = "dual_selector"

const (
	modePreferIPv4 = iota
	modePreferIPv6

	defaultWaitTimeout      = time.Millisecond * 250
	defaultSubRoutineTimout = time.Second * 5
)

func init() {
	coremain.RegNewPluginFunc(PluginType, Init, func() interface{} { return new(Args) })
	coremain.RegNewPersetPluginFunc("_prefer_ipv4", func(bp *coremain.BP) (coremain.Plugin, error) {
		return &Selector{BP: bp, mode: modePreferIPv4, waitTimeout: defaultWaitTimeout}, nil
	})
	coremain.RegNewPersetPluginFunc("_prefer_ipv6", func(bp *coremain.BP) (coremain.Plugin, error) {
		return &Selector{BP: bp, mode: modePreferIPv6, waitTimeout: defaultWaitTimeout}, nil
	})
}

type Args struct {
	Mode        int `yaml:"mode"`
	WaitTimeout int `yaml:"wait_timeout"`
}

var _ coremain.ExecutablePlugin = (*Selector)(nil)

type Selector struct {
	*coremain.BP
	mode        int
	waitTimeout time.Duration
}

// Exec implements handler.Executable.
func (s *Selector) Exec(ctx context.Context, qCtx *query_context.Context, next executable_seq.ExecutableChainNode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	q := qCtx.Q()
	if len(q.Question) != 1 { // skip wired query with multiple questions.
		return executable_seq.ExecChainNode(ctx, qCtx, next)
	}

	qtype := q.Question[0].Qtype
	// skip queries that have preferred type or have other unrelated qtypes.
	if (qtype == dns.TypeA && s.mode == modePreferIPv4) || (qtype == dns.TypeAAAA && s.mode == modePreferIPv6) || (qtype != dns.TypeA && qtype != dns.TypeAAAA) {
		return executable_seq.ExecChainNode(ctx, qCtx, next)
	}

	// start reference goroutine
	qCtxRef := qCtx.Copy()
	var refQtype uint16
	if qtype == dns.TypeA {
		refQtype = dns.TypeAAAA
	} else {
		refQtype = dns.TypeA
	}
	qCtxRef.Q().Question[0].Qtype = refQtype

	ddl, ok := ctx.Deadline()
	if !ok {
		ddl = time.Now().Add(defaultSubRoutineTimout)
	}
	ctx, cancel := context.WithDeadline(ctx, ddl)
	defer cancel()

	shouldBlock := make(chan struct{}, 0)
	shouldPass := make(chan struct{}, 0)
	go func() {
		err := executable_seq.ExecChainNode(ctx, qCtxRef, next)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			s.L().Warn("reference query routine err", qCtxRef.InfoField(), zap.Error(err))
			close(shouldPass)
			return
		}
		if r := qCtxRef.R(); r != nil && msgAnsHasRR(r, refQtype) {
			// Target domain has reference type.
			close(shouldBlock)
			return
		}
		close(shouldPass)
		return
	}()

	// start original query goroutine
	doneChan := make(chan error, 1)
	qCtxSub := qCtx.Copy()
	go func() {
		doneChan <- executable_seq.ExecChainNode(ctx, qCtxSub, next)
	}()

	var err error
	var block bool
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-shouldBlock: // Reference indicates we should block this query before the original query finished.
		block = true
	case err = <-doneChan: // The original query finished. Waiting for reference.
		waitTimeoutTimer := pool.GetTimer(s.waitTimeout)
		defer pool.ReleaseTimer(waitTimeoutTimer)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-shouldBlock:
			block = true
		case <-shouldPass:
		case <-waitTimeoutTimer.C:
			// We have been waiting the reference query for too long.
			// Something may go wrong. We accept the original reply.
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if block {
		qCtx.SetResponse(dnsutils.GenEmptyReply(q, dns.RcodeSuccess))
		return nil
	}
	*qCtx = *qCtxSub
	return err
}

func Init(bp *coremain.BP, args interface{}) (p coremain.Plugin, err error) {
	a := args.(*Args)
	if a.WaitTimeout < 0 {
		return nil, fmt.Errorf("invalid wait_timeout %d", a.WaitTimeout)
	}
	return NewDualSelector(bp, a), nil
}

func NewDualSelector(bp *coremain.BP, args *Args) *Selector {
	wt := defaultWaitTimeout
	if args.WaitTimeout > 0 {
		wt = time.Duration(args.WaitTimeout) * time.Millisecond
	}
	return &Selector{
		BP:          bp,
		mode:        args.Mode,
		waitTimeout: wt,
	}
}

func msgAnsHasRR(m *dns.Msg, t uint16) bool {
	for _, rr := range m.Answer {
		if rr.Header().Rrtype == t {
			return true
		}
	}
	return false
}
