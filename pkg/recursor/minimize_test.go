package recursor

import (
	"fmt"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestMinimizeCachedAnswer(t *testing.T) {
	e := newTestEnv(t)
	r := e.resolver()
	z := e.zones["insecure.com."]
	z.AddText("c.insecure.com. 300 A 192.0.2.1\n")
	for i := range 8 {
		z.AddText(fmt.Sprintf("host%d.c.insecure.com. 300 A 192.0.2.2\n", i))
	}
	resolve(t, r, query("c.insecure.com.", dns.TypeA, false))
	e.net.reset()
	for i := range 8 {
		resp := resolve(t, r, query(fmt.Sprintf("host%d.c.insecure.com.", i), dns.TypeA, false))
		if len(answerOf(resp, dns.TypeA)) != 1 {
			t.Fatal(resp)
		}
	}
	if n := e.net.countTo(addrInsecure); n != 8 {
		t.Fatalf("sent %d queries for 8 siblings", n)
	}
}
func TestMinimizeReuseAndExpiry(t *testing.T) {
	for _, qt := range []string{"A 192.0.2.1", "TXT text"} {
		t.Run(qt, func(t *testing.T) {
			e := newTestEnv(t)
			r := e.resolver()
			z := e.zones["insecure.com."]
			const name = "c.insecure.com."
			z.AddText(name + " 300 " + qt + "\n")
			for i := range 3 {
				z.AddText(fmt.Sprintf("host%d.c.insecure.com. 300 A 192.0.2.2\n", i))
			}
			for i := range 3 {
				if i == 2 {
					e.clock.Advance(301 * time.Second)
				}
				resolve(t, r, query(fmt.Sprintf("host%d.c.insecure.com.", i), dns.TypeA, false))
				got := e.net.count(func(q fakeQuery) bool { return q.name == name && q.qtype == dns.TypeA })
				if got != 1+i/2 {
					t.Fatalf("intermediate queries after request %d: %d", i, got)
				}
			}
		})
	}
}

func TestMinimizeRequiresValidSignature(t *testing.T) {
	for _, bad := range []bool{false, true} {
		e := newTestEnv(t)
		z := e.zones["example.org."]
		z.AddText(zoneText("c.example.org. 300 A 192.0.2.1", "first.c.example.org. 300 A 192.0.2.2", "next.c.example.org. 300 A 192.0.2.3"))
		z.Resign()
		if bad {
			e.net.server(addrExampleOrg).handler = func(q *dns.Msg) *dns.Msg {
				m := z.Answer(q)
				if q.Question[0].Name == "c.example.org." {
					m.Answer = stripType(m.Answer, dns.TypeRRSIG)
				}
				return m
			}
		}
		r := e.resolver()
		for _, name := range []string{"first.c.example.org.", "next.c.example.org."} {
			if resp := resolve(t, r, query(name, dns.TypeA, true)); !resp.AuthenticatedData {
				t.Fatal(resp)
			}
		}
		expected := 1
		if bad {
			expected = 2
		}
		if n := e.net.count(func(q fakeQuery) bool { return q.name == "c.example.org." && q.qtype == dns.TypeA }); n != expected {
			t.Fatalf("bad=%t sent %d queries", bad, n)
		}
	}
}
