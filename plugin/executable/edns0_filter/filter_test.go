package edns0_filter

import (
	"testing"

	"github.com/miekg/dns"
)

func TestFilterOptions(t *testing.T) {
	ecs := []uint16{dns.EDNS0SUBNET}
	padding := []uint16{dns.EDNS0PADDING}
	for _, tt := range []struct {
		name string
		args Args
		want []uint16
	}{
		{"discard", Args{Discard: padding}, ecs},
		{"accept", Args{Keep: padding}, padding},
		{"accept first", Args{Keep: ecs, Discard: ecs}, ecs},
		{"default", Args{}, nil},
		{"no edns", Args{NoEDNS: true, Keep: ecs, Discard: padding}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
			q.SetEdns0(1232, true)
			q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_PADDING{}, &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET}}
			NewFilter(nil, &tt.args).applyFilter(q)
			opt := q.IsEdns0()
			if tt.args.NoEDNS {
				if opt != nil {
					t.Fatal("expected EDNS removal")
				}
				return
			}
			if opt == nil || !opt.Do() || opt.UDPSize() != 1232 || len(opt.Option) != len(tt.want) {
				t.Fatalf("unexpected EDNS record: %v", opt)
			}
			for i, code := range tt.want {
				if opt.Option[i].Option() != code {
					t.Fatalf("expected option %d, got %v", code, opt.Option[i])
				}
			}
		})
	}
}
