package executable_seq

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"
	"go.uber.org/zap"

	"github.com/pmkol/mosdns-x/pkg/query_context"
)

type countingNode struct {
	NodeLinker
	calls  int
	cancel context.CancelFunc
}

func (n *countingNode) Exec(ctx context.Context, qCtx *query_context.Context, next ExecutableChainNode) error {
	n.calls++
	if n.cancel != nil {
		n.cancel()
	}
	return ExecChainNode(ctx, qCtx, next)
}

func TestCanceledChain(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	first, second := &countingNode{cancel: cancel}, new(countingNode)
	first.LinkNext(second)
	q := query_context.NewContext(new(dns.Msg), nil)
	if err := ExecChainNode(ctx, q, first); err != context.Canceled || first.calls != 1 || second.calls != 0 {
		t.Fatalf("err=%v, calls=%d,%d", err, first.calls, second.calls)
	}
	if err := ExecChainNode(ctx, q, first); err != context.Canceled || first.calls != 1 {
		t.Fatalf("restarted canceled sequence: %v, calls=%d", err, first.calls)
	}
}

func TestParallelCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	n := &waitingNode{started: make(chan context.Context, 1)}
	p := &ParallelNode{s: []ExecutableChainNode{n}, logger: zap.NewNop(), timeout: time.Second}
	done := make(chan error, 1)
	go func() { done <- p.exec(ctx, query_context.NewContext(new(dns.Msg), nil)) }()
	branch := n.waitStarted(t, ctx)
	cancel()
	if err := <-done; err != context.Canceled || branch.Err() != context.Canceled {
		t.Fatalf("parent=%v, branch=%v", err, branch.Err())
	}
}

func BenchmarkExecChainNode(b *testing.B) {
	ctx, cancel := context.WithTimeout(b.Context(), time.Hour)
	defer cancel()
	q := query_context.NewContext(new(dns.Msg), nil)
	for _, size := range []int{1, 10} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			var head ExecutableChainNode
			for range size {
				n := new(countingNode)
				n.LinkNext(head)
				head = n
			}
			b.ReportAllocs()
			for b.Loop() {
				if err := ExecChainNode(ctx, q, head); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
