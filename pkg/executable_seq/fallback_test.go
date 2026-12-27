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
	"testing"
	"time"

	"github.com/miekg/dns"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/pmkol/mosdns-x/pkg/query_context"
)

type waitingNode struct {
	NodeLinker
	started chan context.Context
	release chan struct{}
}

func (n *waitingNode) Exec(ctx context.Context, q *query_context.Context, _ ExecutableChainNode) error {
	n.started <- ctx
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-n.release:
		q.SetResponse(new(dns.Msg))
		return nil
	}
}

func (n *waitingNode) waitStarted(t *testing.T, ctx context.Context) context.Context {
	t.Helper()
	select {
	case branch := <-n.started:
		return branch
	case <-ctx.Done():
		t.Fatal("branch did not start")
		return nil
	}
}

func startFallback(t *testing.T, f *FallbackNode, next ExecutableChainNode) (context.Context, context.CancelFunc, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	t.Cleanup(cancel)
	done := make(chan error, 1)
	go func() { done <- f.Exec(ctx, query_context.NewContext(new(dns.Msg), nil), next) }()
	return ctx, cancel, done
}

func TestFallbackStartsBeforeWarningCompletes(t *testing.T) {
	block := make(chan struct{})
	logging := make(chan struct{})
	core, _ := observer.New(zap.WarnLevel)
	logger := zap.New(core, zap.Hooks(func(zapcore.Entry) error {
		close(logging)
		<-block
		return nil
	}))
	secondary := &waitingNode{started: make(chan context.Context, 1), release: make(chan struct{})}
	close(secondary.release)
	f := &FallbackNode{
		primary:   WrapExecutable(&DummyExecutable{WantErr: errors.New("failed")}),
		secondary: secondary, logger: logger, fastFallbackDuration: time.Second,
	}
	ctx, _, done := startFallback(t, f, nil)
	select {
	case <-logging:
	case <-ctx.Done():
		close(block)
		t.Fatal("primary did not fail")
	}
	select {
	case <-secondary.started:
	case <-ctx.Done():
		t.Error("logging delayed the secondary")
	}
	close(block)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestFallbackCancellation(t *testing.T) {
	for _, tt := range []struct {
		name    string
		fast    bool
		standby bool
	}{
		{"delayed", true, false},
		{"standby", true, true},
		{"parallel", false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			primary := &waitingNode{started: make(chan context.Context, 1)}
			secondary := &waitingNode{started: make(chan context.Context, 1)}
			f := &FallbackNode{
				primary: primary, secondary: secondary, primaryST: newStatusTracker(1, 3),
				logger: zap.NewNop(), alwaysStandby: tt.standby,
			}
			if tt.fast {
				f.fastFallbackDuration = time.Second
			} else {
				f.primaryST.update(1)
			}
			before := f.primaryST.p
			ctx, cancel, done := startFallback(t, f, nil)
			branches := []context.Context{primary.waitStarted(t, ctx)}
			if !tt.fast || tt.standby {
				branches = append(branches, secondary.waitStarted(t, ctx))
			}
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("unexpected error: %v", err)
			}
			for _, branch := range branches {
				if branch.Err() != context.Canceled {
					t.Fatal("branch still running after cancellation")
				}
			}
			if len(secondary.started) != 0 {
				t.Fatal("unexpected secondary query")
			}
			f.primaryST.Lock()
			defer f.primaryST.Unlock()
			if f.primaryST.p != before {
				t.Fatal("client cancellation affected primary health")
			}
		})
	}
}

func TestFallbackRecoveryAfterSecondaryWins(t *testing.T) {
	primary := &waitingNode{started: make(chan context.Context, 1), release: make(chan struct{})}
	secondary := &waitingNode{started: make(chan context.Context, 1), release: make(chan struct{})}
	f := &FallbackNode{
		primary: primary, secondary: secondary, primaryST: newStatusTracker(1, 1),
		logger: zap.NewNop(),
	}
	f.primaryST.update(1)
	ctx, cancel, done := startFallback(t, f, nil)
	probe := primary.waitStarted(t, ctx)
	secondary.waitStarted(t, ctx)
	close(secondary.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	cancel()
	if probe.Err() != nil {
		t.Fatal("lost primary health sample after secondary won")
	}
	close(primary.release)
	<-probe.Done()
	if !f.primaryST.good() {
		t.Fatal("successful primary did not clear fallback status")
	}
}

func TestFallbackCancellationDuringNext(t *testing.T) {
	primary := &waitingNode{started: make(chan context.Context, 1)}
	next := &waitingNode{started: make(chan context.Context, 1)}
	f := &FallbackNode{
		primary: primary, secondary: WrapExecutable(&DummyExecutable{WantR: new(dns.Msg)}),
		primaryST: newStatusTracker(1, 3), logger: zap.NewNop(),
	}
	f.primaryST.update(1)
	ctx, cancel, done := startFallback(t, f, next)
	probe := primary.waitStarted(t, ctx)
	next.waitStarted(t, ctx)
	cancel()
	if err := <-done; err != context.Canceled || probe.Err() != context.Canceled {
		t.Fatalf("request=%v, primary=%v", err, probe.Err())
	}
}

func Test_FallbackECS_fallback(t *testing.T) {
	r1 := new(dns.Msg)
	r2 := new(dns.Msg)
	er := errors.New("")

	tests := []struct {
		name    string
		r1      *dns.Msg
		e1      error
		r2      *dns.Msg
		e2      error
		wantR   *dns.Msg
		wantErr bool
	}{
		{"failed 0", nil, er, r2, nil, nil, true}, // warm up
		{"failed 1", nil, er, r2, nil, nil, true},
		{"failed 2", nil, er, r2, nil, r2, false}, // trigger fallback
		{"failed 3", nil, nil, r2, nil, r2, false},
		{"failed 3", r1, nil, nil, nil, r1, false}, // primary success
		{"success 1 failed 2", r1, nil, nil, nil, r1, false},
		{"success 2 failed 1", nil, er, nil, nil, nil, true}, // end of fallback, but primary returns an error again
		{"success 1 failed 2", nil, er, nil, er, nil, true},  // no response
	}
	conf := &FallbackConfig{
		Primary:       []interface{}{"p1"},
		Secondary:     []interface{}{"p2"},
		StatLength:    2,
		Threshold:     3,
		FastFallback:  0,
		AlwaysStandby: false,
	}

	execs := make(map[string]Executable)
	p1 := &DummyExecutable{}
	execs["p1"] = p1
	p2 := &DummyExecutable{}
	execs["p2"] = p2

	fallbackECS, err := ParseFallbackNode(conf, zap.NewNop(), execs, nil)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p1.Lock()
			p1.WantR = tt.r1
			p1.WantErr = tt.e1
			p1.Unlock()
			p2.Lock()
			p2.WantR = tt.r2
			p2.WantErr = tt.e2
			p2.Unlock()

			qCtx := query_context.NewContext(new(dns.Msg), nil)
			err = ExecChainNode(ctx, qCtx, WrapExecutable(fallbackECS))
			if tt.wantErr != (err != nil) {
				t.Fatalf("execCmd() error = %v, wantErr %v", err, tt.wantErr)
			}

			if tt.wantR != qCtx.R() {
				t.Fatalf("execCmd() qCtx.R() = %p, wantR %p", qCtx.R(), tt.wantR)
			}

			time.Sleep(time.Millisecond * 20) // wait for statusTracker.update()
		})
	}
}

func Test_FallbackECS_fast_fallback(t *testing.T) {
	r1 := new(dns.Msg)
	r2 := new(dns.Msg)

	er := errors.New("")

	tests := []struct {
		name          string
		r1            *dns.Msg
		e1            error
		l1            int
		r2            *dns.Msg
		e2            error
		l2            int
		alwaysStandby bool
		wantLatency   int
		wantR         *dns.Msg
		wantErr       bool
	}{
		{"p succeed", r1, nil, 50, r2, nil, 0, false, 70, r1, false},
		{"p failed", nil, er, 0, r2, nil, 0, false, 20, r2, false},
		{"p timeout", r1, nil, 200, r2, nil, 0, false, 120, r2, false},
		{"p timeout, s failed", r1, nil, 200, nil, er, 0, false, 220, r1, false},
		{"all timeout", r1, nil, 400, r2, nil, 400, false, 320, nil, true},
		{"always standby p succeed", r1, nil, 50, r2, nil, 0, true, 70, r1, false},
		{"always standby p failed", nil, er, 50, r2, nil, 50, true, 70, r2, false},
		{"always standby p timeout", r1, nil, 200, r2, nil, 50, true, 120, r2, false},
		{"always standby p timeout, s failed", r1, nil, 200, nil, er, 0, true, 220, r1, false},
		{"always standby all timeout", r1, nil, 400, r2, nil, 400, true, 320, nil, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conf := &FallbackConfig{
				Primary:       []interface{}{"p1"},
				Secondary:     []interface{}{"p2"},
				StatLength:    0, // never trigger the normal fallback mode
				Threshold:     0,
				FastFallback:  100,
				AlwaysStandby: tt.alwaysStandby,
			}

			execs := make(map[string]Executable)
			execs["p1"] = &DummyExecutable{
				WantSleep: time.Duration(tt.l1) * time.Millisecond,
				WantR:     tt.r1,
				WantErr:   tt.e1,
			}
			execs["p2"] = &DummyExecutable{
				WantSleep: time.Duration(tt.l2) * time.Millisecond,
				WantR:     tt.r2,
				WantErr:   tt.e2,
			}

			fallbackECS, err := ParseFallbackNode(conf, zap.NewNop(), execs, nil)
			if err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()

			start := time.Now()
			qCtx := query_context.NewContext(new(dns.Msg), nil)
			err = ExecChainNode(ctx, qCtx, WrapExecutable(fallbackECS))
			if time.Since(start) > time.Millisecond*time.Duration(tt.wantLatency) {
				t.Fatalf("execCmd() timeout: latency = %vms, want = %vms", time.Since(start).Milliseconds(), tt.wantLatency)
			}
			if tt.wantErr != (err != nil) {
				t.Fatalf("execCmd() error = %v, wantErr %v", err, tt.wantErr)
			}

			if tt.wantR != qCtx.R() {
				t.Fatalf("execCmd() qCtx.R() = %p, wantR %p", qCtx.R(), tt.wantR)
			}
		})
	}
}

func Test_statusTracker(t *testing.T) {
	tests := []struct {
		name string
		in   []uint8

		wantGood bool
	}{
		{"start0", nil, true},
		{"start1", []uint8{0}, true},
		{"start2", []uint8{0, 0}, true},
		{"start3", []uint8{0, 0, 0}, true},
		{"start4", []uint8{1, 1}, true},
		{"start5", []uint8{1, 1, 1}, false},
		{"start6", []uint8{1, 1, 1, 0}, false},
		{"run1", []uint8{1, 1, 1, 0, 0}, true},
		{"run2", []uint8{1, 1, 1, 1, 1, 1, 0, 0}, true},
		{"run3", []uint8{0, 0, 0, 0, 0, 1, 1, 1}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st := newStatusTracker(3, 4)
			for _, s := range tt.in {
				st.update(s)
			}

			if st.good() != tt.wantGood {
				t.Fatal()
			}
		})
	}
}
