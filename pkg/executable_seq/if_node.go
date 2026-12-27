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
	"fmt"
	"strconv"
	"sync"

	"github.com/Knetic/govaluate"
	"go.uber.org/zap"

	"github.com/pmkol/mosdns-x/pkg/query_context"
)

// ConditionNodeConfig is a config to build a ConditionNode.
type ConditionNodeConfig struct {
	If string `yaml:"if"`

	// See BuildExecutableLogicTree.
	Exec     interface{} `yaml:"exec"`
	ElseExec interface{} `yaml:"else_exec"`
}

// ConditionNode implement handler.ExecutableChainNode.
// Internal ConditionNode.ExecutableNode will also be linked by
// LinkPrevious and LinkNext.
type ConditionNode struct {
	ConditionMatcher   Matcher // if ConditionMatcher is nil, ConditionNode is a no-op.
	ExecutableNode     ExecutableChainNode
	ElseExecutableNode ExecutableChainNode

	next ExecutableChainNode
}

func (b *ConditionNode) Next() ExecutableChainNode {
	return b.next
}

func (b *ConditionNode) LinkNext(n ExecutableChainNode) {
	b.next = n
	if b.ExecutableNode != nil {
		LastNode(b.ExecutableNode).LinkNext(n)
	}
	if b.ElseExecutableNode != nil {
		LastNode(b.ElseExecutableNode).LinkNext(n)
	}
}

func ParseConditionNode(
	cfg *ConditionNodeConfig,
	logger *zap.Logger,
	execs map[string]Executable,
	matchers map[string]Matcher,
) (*ConditionNode, error) {
	if logger == nil {
		logger = zap.NewNop()
	}

	cn := new(ConditionNode)
	cm, err := newConditionMatcher(logger.Named("if"), cfg.If, matchers)
	if err != nil {
		return nil, err
	}
	cn.ConditionMatcher = cm

	if cfg.Exec != nil {
		cn.ExecutableNode, err = BuildExecutableLogicTree(cfg.Exec, logger.Named("exec"), execs, matchers)
		if err != nil {
			return nil, fmt.Errorf("failed to parse exec command: %w", err)
		}
	}
	if cfg.ElseExec != nil {
		cn.ElseExecutableNode, err = BuildExecutableLogicTree(cfg.ElseExec, logger.Named("else_exec"), execs, matchers)
		if err != nil {
			return nil, fmt.Errorf("failed to parse else_exec command: %w", err)
		}
	}

	return cn, nil
}

type conditionMatcher struct {
	lg         *zap.Logger
	expr       *govaluate.EvaluableExpression
	matchers   map[string]Matcher
	paramsPool sync.Pool
	simple     *simpleCondition
}

type simpleCondition struct {
	terms             []Matcher
	shortCircuitValue bool
	negate            bool
}

func compileSimpleCondition(tokens []govaluate.ExpressionToken, matchers map[string]Matcher) *simpleCondition {
	terms := make([]Matcher, 0, len(matchers))
	var op string
	depth := 0
	wantTerm := true
	negate := false
	for _, token := range tokens {
		switch token.Kind {
		case govaluate.CLAUSE:
			if !wantTerm {
				return nil
			}
			depth++
		case govaluate.CLAUSE_CLOSE:
			if wantTerm || depth == 0 {
				return nil
			}
			depth--
		case govaluate.PREFIX:
			if len(terms) != 0 || negate || token.Value != "!" {
				return nil
			}
			negate = true
		case govaluate.VARIABLE:
			if !wantTerm {
				return nil
			}
			terms = append(terms, matchers[token.Value.(string)])
			wantTerm = false
		case govaluate.LOGICALOP:
			if wantTerm || negate || (token.Value != "&&" && token.Value != "||") {
				return nil
			}
			if op != "" && token.Value != op {
				return nil
			}
			op = token.Value.(string)
			wantTerm = true
		default:
			return nil
		}
	}
	if wantTerm || depth != 0 {
		return nil
	}
	return &simpleCondition{terms: terms, shortCircuitValue: op == "||", negate: negate}
}

func (s *simpleCondition) match(ctx context.Context, qCtx *query_context.Context) (bool, error) {
	var matched bool
	for _, term := range s.terms {
		ok, err := term.Match(ctx, qCtx)
		if err != nil {
			return false, err
		}
		matched = ok
		if matched == s.shortCircuitValue {
			break
		}
	}
	if s.negate {
		matched = !matched
	}
	return matched, nil
}

func newConditionMatcher(lg *zap.Logger, s string, matchers map[string]Matcher) (*conditionMatcher, error) {
	cm := &conditionMatcher{
		lg:       lg,
		matchers: make(map[string]Matcher),
	}

	expr, err := govaluate.NewEvaluableExpression(s)
	if err != nil {
		return nil, err
	}

	cm.expr = expr
	vs := expr.Vars()
	for _, tag := range vs {
		m := matchers[tag]
		if m == nil {
			return nil, fmt.Errorf("cannot find matcher %s", tag)
		}
		cm.matchers[tag] = m
	}

	// params type check
	expr.ChecksTypes = true
	params := make(govaluate.MapParameters)
	for tag := range cm.matchers {
		params[tag] = true
	}
	if _, err := expr.Eval(params); err != nil {
		return nil, fmt.Errorf("invalid param, %w", err)
	}

	cm.simple = compileSimpleCondition(expr.Tokens(), cm.matchers)
	return cm, nil
}

type exprParams struct {
	ctx      context.Context
	qCtx     *query_context.Context
	matchers map[string]Matcher
	results  map[string]bool
}

func (e *exprParams) Get(name string) (interface{}, error) {
	matcher, ok := e.matchers[name]
	if !ok {
		return nil, fmt.Errorf("cannot find var %s", name)
	}
	res, err := matcher.Match(e.ctx, e.qCtx)
	if err != nil {
		return nil, err
	}
	if e.results != nil {
		e.results[name] = res
	}
	return res, nil
}

// A helper func for better log.
func (e *exprParams) makeResultZapFields(res bool) []zap.Field {
	o := make([]zap.Field, 2, len(e.results)+2)
	o[0] = e.qCtx.InfoField()
	o[1] = zap.Bool("result", res)
	for s, result := range e.results {
		o = append(o, zap.String(s, strconv.FormatBool(result)))
	}
	return o
}

func (m *conditionMatcher) Match(ctx context.Context, qCtx *query_context.Context) (bool, error) {
	debug := m.lg.Core().Enabled(zap.DebugLevel)
	if !debug && m.simple != nil {
		return m.simple.match(ctx, qCtx)
	}
	params, ok := m.paramsPool.Get().(*exprParams)
	if !ok {
		params = &exprParams{matchers: m.matchers}
	}
	params.ctx, params.qCtx = ctx, qCtx
	if !debug {
		params.results = nil
	} else if params.results == nil {
		params.results = make(map[string]bool, len(m.matchers))
	}
	defer func() {
		params.ctx, params.qCtx = nil, nil
		clear(params.results)
		m.paramsPool.Put(params)
	}()

	out, err := m.expr.Eval(params)
	if err != nil {
		return false, err
	}
	res := out.(bool)
	if params.results != nil {
		if entry := m.lg.Check(zap.DebugLevel, "condition matcher result"); entry != nil {
			entry.Write(params.makeResultZapFields(res)...)
		}
	}
	return res, nil
}

func (b *ConditionNode) Exec(ctx context.Context, qCtx *query_context.Context, next ExecutableChainNode) (err error) {
	if b.ConditionMatcher != nil {
		ok, err := b.ConditionMatcher.Match(ctx, qCtx)
		if err != nil {
			return fmt.Errorf("matcher failed: %w", err)
		}
		if ok && b.ExecutableNode != nil {
			return ExecChainNode(ctx, qCtx, b.ExecutableNode)
		} else if !ok && b.ElseExecutableNode != nil {
			return ExecChainNode(ctx, qCtx, b.ElseExecutableNode)
		}
	}

	return ExecChainNode(ctx, qCtx, next)
}
