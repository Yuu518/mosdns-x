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

package executable_seq

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"github.com/pmkol/mosdns-x/pkg/pool"
	"github.com/pmkol/mosdns-x/pkg/query_context"
)

type FallbackConfig struct {
	// Primary exec sequence.
	Primary interface{} `yaml:"primary"`
	// Secondary exec sequence.
	Secondary interface{} `yaml:"secondary"`

	StatLength int `yaml:"stat_length"` // A Zero value disables the normal fallback.
	Threshold  int `yaml:"threshold"`

	// FastFallback threshold in milliseconds. Zero means fast fallback is disabled.
	FastFallback int `yaml:"fast_fallback"`

	// AlwaysStandby: secondary should always stand by in fast fallback.
	AlwaysStandby bool `yaml:"always_standby"`
}

type FallbackNode struct {
	primary              ExecutableChainNode
	secondary            ExecutableChainNode
	fastFallbackDuration time.Duration
	alwaysStandby        bool

	primaryST *statusTracker // nil if normal fallback is disabled
	logger    *zap.Logger    // not nil
}

type statusTracker struct {
	sync.Mutex
	threshold int
	status    []uint8 // 0 means success, !0 means failed
	p         int
	s         int
	f         int
}

func newStatusTracker(threshold, statLength int) *statusTracker {
	return &statusTracker{
		threshold: threshold,
		status:    make([]uint8, statLength),
		s:         statLength,
	}
}

func (t *statusTracker) good() bool {
	t.Lock()
	defer t.Unlock()
	return t.f < t.threshold
}

func (t *statusTracker) update(s uint8) {
	t.Lock()
	defer t.Unlock()

	if s > 0 {
		t.f++
	} else {
		t.s++
	}

	if t.p >= len(t.status) {
		t.p = 0
	}
	oldS := t.status[t.p]
	if oldS > 0 {
		t.f--
	} else {
		t.s--
	}

	t.status[t.p] = s
	t.p++
}

func ParseFallbackNode(
	c *FallbackConfig,
	logger *zap.Logger,
	execs map[string]Executable,
	matchers map[string]Matcher,
) (*FallbackNode, error) {
	if c.Primary == nil {
		return nil, errors.New("primary is empty")
	}
	if c.Secondary == nil {
		return nil, errors.New("secondary is empty")
	}
	if logger == nil {
		logger = zap.NewNop()
	}

	primaryECS, err := BuildExecutableLogicTree(c.Primary, logger.Named("primary"), execs, matchers)
	if err != nil {
		return nil, fmt.Errorf("invalid primary sequence: %w", err)
	}

	secondaryECS, err := BuildExecutableLogicTree(c.Secondary, logger.Named("secondary"), execs, matchers)
	if err != nil {
		return nil, fmt.Errorf("invalid secondary sequence: %w", err)
	}

	fallbackECS := &FallbackNode{
		primary:              primaryECS,
		secondary:            secondaryECS,
		fastFallbackDuration: time.Duration(c.FastFallback) * time.Millisecond,
		alwaysStandby:        c.AlwaysStandby,
	}

	if c.StatLength > 0 {
		if c.Threshold > c.StatLength {
			c.Threshold = c.StatLength
		}
		fallbackECS.primaryST = newStatusTracker(c.Threshold, c.StatLength)
	}

	if logger != nil {
		fallbackECS.logger = logger
	} else {
		fallbackECS.logger = zap.NewNop()
	}

	return fallbackECS, nil
}

func (f *FallbackNode) Exec(ctx context.Context, qCtx *query_context.Context, next ExecutableChainNode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	good := f.primaryST == nil || f.primaryST.good()
	if good && f.fastFallbackDuration <= 0 {
		err := ExecChainNode(ctx, qCtx, f.primary)
		if ctx.Err() != context.Canceled {
			f.recordPrimary(qCtx, err)
		}
		if err != nil {
			return err
		}
		return ExecChainNode(ctx, qCtx, next)
	}
	if !good {
		f.logger.Debug("primary is not good", qCtx.InfoField())
	}
	return f.doFallback(ctx, qCtx, next, good)
}

func (f *FallbackNode) recordPrimary(qCtx *query_context.Context, err error) {
	if f.primaryST != nil {
		if err != nil || qCtx.R() == nil {
			f.primaryST.update(1)
		} else {
			f.primaryST.update(0)
		}
	}
}

func makeDdlCtx(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, timeout)
}

func (f *FallbackNode) primaryContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if f.primaryST == nil {
		return makeDdlCtx(ctx, defaultParallelTimeout)
	}
	ddl, ok := ctx.Deadline()
	if !ok {
		ddl = time.Now().Add(defaultParallelTimeout)
	}
	return context.WithDeadline(context.WithoutCancel(ctx), ddl)
}

func (f *FallbackNode) doFallback(parent context.Context, qCtx *query_context.Context, next ExecutableChainNode, fast bool) error {
	ctx, cancel := context.WithCancel(parent)
	c := make(chan *parallelECSResult, 2) // buf size is 2, avoid blocking.
	primaryIndex := 0
	if fast {
		primaryIndex = 1
	}
	primaryCtx, cancelPrimary := f.primaryContext(ctx)
	var finished atomic.Bool
	if f.primaryST != nil {
		stop := context.AfterFunc(parent, func() {
			if parent.Err() == context.Canceled {
				cancelPrimary()
			}
		})
		defer func() {
			stop()
			if parent.Err() == context.Canceled {
				cancelPrimary()
			} else {
				finished.Store(true)
			}
		}()
	}
	qCtxP := qCtx.Copy()
	go func() {
		defer cancelPrimary()
		if parent.Err() == context.Canceled && !finished.Load() {
			return
		}
		err := ExecChainNode(primaryCtx, qCtxP, f.primary)
		if parent.Err() != context.Canceled || finished.Load() {
			f.recordPrimary(qCtxP, err)
		}
		c <- &parallelECSResult{
			qCtx: qCtxP,
			err:  err,
			from: primaryIndex,
		}
	}()

	err := f.waitFallback(ctx, qCtx, c, fast)
	cancel()
	if err != nil {
		return err
	}
	return ExecChainNode(parent, qCtx, next)
}

func (f *FallbackNode) waitFallback(ctx context.Context, qCtx *query_context.Context, c chan *parallelECSResult, fast bool) error {
	if !fast {
		f.startSecondary(ctx, qCtx, c, 1)
		return asyncWait(ctx, qCtx, f.logger, c, 2)
	}

	timer := pool.GetTimer(f.fastFallbackDuration)
	defer pool.ReleaseTimer(timer)
	const fastSecondary = 2
	if f.alwaysStandby {
		f.startSecondary(ctx, qCtx, c, fastSecondary)
	}

	var primary, standby *parallelECSResult
wait:
	for primary == nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case res := <-c:
			if res.from == fastSecondary {
				standby = res
			} else {
				primary = res
			}
		case <-timer.C:
			break wait
		}
	}

	if !f.alwaysStandby && (primary == nil || primary.err != nil || primary.qCtx.R() == nil) {
		f.startSecondary(ctx, qCtx, c, fastSecondary)
	}
	total := 2
	for _, res := range [...]*parallelECSResult{primary, standby} {
		if res == nil {
			continue
		}
		if ok, err := res.accept(ctx, qCtx, f.logger); ok || err != nil {
			return err
		}
		total--
	}
	return asyncWait(ctx, qCtx, f.logger, c, total)
}

func (f *FallbackNode) startSecondary(ctx context.Context, qCtx *query_context.Context, c chan<- *parallelECSResult, from int) {
	if ctx.Err() != nil {
		return
	}
	qCtxS := qCtx.Copy()
	go func() {
		cCtx, cancel := makeDdlCtx(ctx, defaultParallelTimeout)
		defer cancel()
		err := ExecChainNode(cCtx, qCtxS, f.secondary)
		c <- &parallelECSResult{qCtx: qCtxS, err: err, from: from}
	}()
}
