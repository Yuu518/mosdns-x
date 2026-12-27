package query_context

import (
	"net/netip"
	"testing"

	"github.com/miekg/dns"
)

func TestCopyQuery(t *testing.T) {
	q := new(dns.Msg).SetQuestion("example.org.", dns.TypeA)
	src := NewContext(q, NewRequestMeta(netip.MustParseAddr("192.0.2.1")))
	src.AddMark(42)
	src.SetResponse(new(dns.Msg).SetReply(q))
	dst := src.CopyQuery()
	if dst.R() != nil || dst.HasMark(42) {
		t.Fatal("copied reply or marks")
	}
	if dst.Id() != src.Id() || dst.StartTime() != src.StartTime() || dst.ReqMeta() != src.ReqMeta() || dst.OriginalQuery() != src.OriginalQuery() {
		t.Fatal("lost query metadata")
	}
	dst.Q().Question[0].Name = "changed.example."
	if q.Question[0].Name != "example.org." {
		t.Fatal("query modified through copy")
	}
	full := src.Copy()
	if !full.HasMark(42) || full.R() == nil || full.R() == src.R() {
		t.Fatal("full copy lost state or shared response")
	}
}
