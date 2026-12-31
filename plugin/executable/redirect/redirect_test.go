package redirect

import (
	"context"
	"testing"

	"github.com/miekg/dns"

	"github.com/pmkol/mosdns-x/coremain"
	"github.com/pmkol/mosdns-x/pkg/executable_seq"
	"github.com/pmkol/mosdns-x/pkg/query_context"
)

type redirectTarget struct {
	executable_seq.NodeLinker
	err error
}

func (n *redirectTarget) Exec(_ context.Context, qCtx *query_context.Context, _ executable_seq.ExecutableChainNode) error {
	*qCtx = *qCtx.Copy()
	if n.err != nil {
		return n.err
	}
	qCtx.SetResponse(new(dns.Msg).SetReply(qCtx.Q()))
	return nil
}

func TestRedirectRestoresQuery(t *testing.T) {
	bp := coremain.NewBP("test", PluginType, nil, new(coremain.Mosdns))
	p, err := newRedirect(bp, &Args{Rule: []string{"example.org target.example.org"}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, wantErr := range []error{nil, context.DeadlineExceeded} {
		q := new(dns.Msg).SetQuestion("example.org.", dns.TypeA)
		qCtx := query_context.NewContext(q, nil)
		if err := p.Exec(t.Context(), qCtx, &redirectTarget{err: wantErr}); err != wantErr {
			t.Fatalf("got %v, want %v", err, wantErr)
		}
		if q.Question[0].Name != "example.org." || qCtx.Q().Question[0].Name != "example.org." {
			t.Fatalf("original query %v, current query %v", q.Question, qCtx.Q().Question)
		}
		if wantErr == nil {
			r := qCtx.R()
			if r.Question[0].Name != "example.org." || len(r.Answer) != 1 || r.Answer[0].(*dns.CNAME).Target != "target.example.org." {
				t.Fatalf("unexpected redirect response: %v", r)
			}
		}
	}
}
