package fastforward

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/pmkol/mosdns-x/coremain"
	"github.com/pmkol/mosdns-x/pkg/bundled_upstream"
	"github.com/pmkol/mosdns-x/pkg/dnsutils"
	"github.com/pmkol/mosdns-x/pkg/executable_seq"
	"github.com/pmkol/mosdns-x/pkg/query_context"
	"github.com/pmkol/mosdns-x/pkg/upstream/transport"
)

type testUpstream struct {
	trusted  bool
	calls    atomic.Int32
	exchange func(context.Context, *dns.Msg) (*dns.Msg, error)
}

func (u *testUpstream) Address() string { return "test" }
func (u *testUpstream) Trusted() bool   { return u.trusted }

func (u *testUpstream) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	u.calls.Add(1)
	return u.exchange(ctx, q)
}

func testForward(t testing.TB, upstreams ...bundled_upstream.Upstream) *fastForward {
	t.Helper()
	f, err := newFastForward(coremain.NewBP("test", PluginType, nil, nil), &Args{Upstream: []*UpstreamConfig{{Addr: "udpme://127.0.0.1"}}})
	if err != nil {
		t.Fatal(err)
	}
	f.upstreamWrappers = upstreams
	t.Cleanup(func() { f.Close() })
	return f
}

func testQuery(id uint16) *dns.Msg {
	q := new(dns.Msg).SetQuestion("example.org.", dns.TypeA)
	q.Id = id
	return q
}

type testResult struct {
	r   *dns.Msg
	err error
}

func startQuery(f *fastForward, ctx context.Context, q *dns.Msg) <-chan testResult {
	ch := make(chan testResult, 1)
	go func() {
		qCtx := query_context.NewContext(q, nil)
		err := f.Exec(ctx, qCtx, nil)
		ch <- testResult{qCtx.R(), err}
	}()
	return ch
}

func checkMetrics(t *testing.T, f *fastForward, upstream, coalesced, waiters int) {
	t.Helper()
	reg := prometheus.NewRegistry()
	f.registerMetrics(reg)
	m, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]int)
	for _, family := range m {
		metric := family.Metric[0]
		got[family.GetName()] = int(metric.GetCounter().GetValue() + metric.GetGauge().GetValue())
	}
	if len(got) != 3 || got["upstream_query_total"] != upstream || got["coalesced_total"] != coalesced || got["coalesced_waiters"] != waiters {
		t.Fatalf("unexpected metrics %v", got)
	}
}

func TestConcurrentQueries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		u := &testUpstream{exchange: func(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
			<-release
			r := new(dns.Msg).SetReply(q)
			r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IP{192, 0, 2, 1}}}
			r.SetEdns0(1232, true)
			dnsutils.AddECS(r.IsEdns0(), dnsutils.NewEDNS0Subnet(net.IP{192, 0, 2, 0}, 24, false), true)
			return r, nil
		}}
		f := testForward(t, u)
		results := make([]<-chan testResult, 100)
		for i := range results {
			results[i] = startQuery(f, t.Context(), testQuery(uint16(i)))
		}
		synctest.Wait()
		checkMetrics(t, f, 1, 99, 99)
		close(release)
		for i, ch := range results {
			got := <-ch
			if got.err != nil || got.r == nil || got.r.Id != uint16(i) {
				t.Fatalf("query %d: %v", i, got)
			}
			a := got.r.Answer[0].(*dns.A)
			ecs := dnsutils.GetMsgECS(got.r)
			if a.Hdr.Ttl != 60 || a.A[0] != 192 || ecs.Address[0] != 192 || got.r.Question[0].Name != "example.org." {
				t.Fatal("shared response data")
			}
			a.Hdr.Ttl = 0
			a.A[0] = 0
			ecs.Address[0] = 0
			got.r.Question[0].Name = "changed."
		}
		if u.calls.Load() != 1 {
			t.Fatalf("expected one upstream query, got %d", u.calls.Load())
		}
		if got := <-startQuery(f, t.Context(), testQuery(123)); got.err != nil || u.calls.Load() != 2 {
			t.Fatal("completed response was reused")
		}
		checkMetrics(t, f, 2, 99, 0)
	})
}

func TestIndependentDeadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := &testUpstream{exchange: func(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(2 * time.Second):
				return new(dns.Msg).SetReply(q), nil
			}
		}}
		f := testForward(t, u)
		short, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		first := startQuery(f, short, testQuery(1))
		synctest.Wait()
		second := startQuery(f, t.Context(), testQuery(2))
		third := startQuery(f, short, testQuery(3))
		synctest.Wait()
		for _, ch := range []<-chan testResult{first, third} {
			if got := <-ch; !errors.Is(got.err, context.DeadlineExceeded) || got.r != nil {
				t.Fatalf("unexpected result %v", got)
			}
		}
		if got := <-second; got.err != nil || got.r == nil || got.r.Id != 2 || u.calls.Load() != 1 {
			t.Fatalf("remaining request %v, calls=%d", got, u.calls.Load())
		}
	})
}

func TestQueryGroups(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		u := &testUpstream{exchange: func(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
			<-release
			return new(dns.Msg).SetReply(q), nil
		}}
		f := testForward(t, u)
		other := testForward(t, u)
		ecsQuery := func(ip net.IP, mask uint8) *dns.Msg {
			q := testQuery(1)
			q.SetEdns0(1232, false)
			dnsutils.AddECS(q.IsEdns0(), dnsutils.NewEDNS0Subnet(ip, mask, ip.To4() == nil), true)
			return q
		}
		cd := testQuery(1)
		cd.CheckingDisabled = true
		rd := testQuery(1)
		rd.RecursionDesired = false
		class := testQuery(1)
		class.Question[0].Qclass = dns.ClassCHAOS
		queries := []*dns.Msg{
			testQuery(1), cd, rd, class,
			new(dns.Msg).SetQuestion("other.example.", dns.TypeA),
			new(dns.Msg).SetQuestion("example.org.", dns.TypeAAAA),
			testQuery(1).SetEdns0(1232, false),
			testQuery(1).SetEdns0(1232, true),
			testQuery(1).SetEdns0(4096, false),
			ecsQuery(net.IPv4(192, 0, 2, 1), 24),
			ecsQuery(net.IPv4(192, 0, 3, 1), 24),
			ecsQuery(net.IPv4(192, 0, 2, 1), 25),
			ecsQuery(net.ParseIP("2001:db8::1"), 48),
		}
		var results []<-chan testResult
		for _, q := range queries {
			duplicate := q.Copy()
			duplicate.Id++
			results = append(results, startQuery(f, t.Context(), q), startQuery(f, t.Context(), duplicate))
		}
		results = append(results, startQuery(f, t.Context(), ecsQuery(net.IPv4(192, 0, 2, 123), 24)), startQuery(other, t.Context(), testQuery(2)))
		synctest.Wait()
		close(release)
		for _, ch := range results {
			if got := <-ch; got.err != nil || got.r == nil {
				t.Fatalf("unexpected result %v", got)
			}
		}
		checkMetrics(t, f, len(queries), len(queries)+1, 0)
		checkMetrics(t, other, 1, 0, 0)
	})
}

func TestSpecialQueries(t *testing.T) {
	multi := testQuery(1)
	multi.Question = append(multi.Question, multi.Question[0])
	llq := testQuery(1).SetEdns0(1232, false)
	llq.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_LLQ{Code: dns.EDNS0LLQ}}
	for _, q := range []*dns.Msg{
		{}, multi, llq, new(dns.Msg).SetReply(testQuery(1)),
		new(dns.Msg).SetUpdate("example.org."),
		new(dns.Msg).SetNotify("example.org."),
		new(dns.Msg).SetAxfr("example.org."),
		new(dns.Msg).SetIxfr("example.org.", 1, "ns.example.org.", "hostmaster.example.org."),
		new(dns.Msg).SetQuestion("example.org.", dns.TypeTKEY),
		testQuery(1).SetTsig("example.org.", dns.HmacSHA256, 300, 1),
	} {
		if canCoalesce(q) {
			t.Fatalf("unexpected coalescing for %v", q)
		}
	}
}

type queryCounter struct {
	count atomic.Int32
}

func (c *queryCounter) Exec(_ context.Context, qCtx *query_context.Context, _ executable_seq.ExecutableChainNode) error {
	c.count.Add(1)
	qCtx.R().Id = qCtx.Q().Id + 1
	return nil
}

func TestParallelUpstreams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		refused := &testUpstream{exchange: func(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
			return new(dns.Msg).SetRcode(q, dns.RcodeRefused), nil
		}}
		release := make(chan struct{})
		trusted := &testUpstream{trusted: true, exchange: func(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
			<-release
			return new(dns.Msg).SetRcode(q, dns.RcodeNameError), nil
		}}
		f := testForward(t, trusted, refused)
		next := new(queryCounter)
		results := make(chan testResult, 10)
		for i := range 10 {
			go func() {
				q := testQuery(uint16(i)).SetEdns0(1232, true)
				c := query_context.NewContext(q, nil)
				err := f.Exec(t.Context(), c, executable_seq.WrapExecutable(next))
				results <- testResult{c.R(), err}
			}()
		}
		synctest.Wait()
		close(release)
		seen := make(map[uint16]bool)
		for range 10 {
			got := <-results
			if got.err != nil || got.r == nil || got.r.Rcode != dns.RcodeNameError || got.r.Id < 1 || got.r.Id > 10 || seen[got.r.Id] {
				t.Fatalf("unexpected result %v", got)
			}
			seen[got.r.Id] = true
		}
		if trusted.calls.Load() != 1 || refused.calls.Load() != 1 || next.count.Load() != 10 {
			t.Fatal("unexpected branch count")
		}
		checkMetrics(t, f, 2, 9, 0)
	})
}

func TestCanceledQueryReplaced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old := make(chan struct{})
		canceled := make(chan struct{})
		release := make(chan struct{})
		u := &testUpstream{exchange: func(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
			if q.Id == 1 {
				<-ctx.Done()
				close(canceled)
				<-old
				return nil, ctx.Err()
			}
			<-release
			return new(dns.Msg).SetReply(q), nil
		}}
		f := testForward(t, u)
		ctx, cancel := context.WithCancel(t.Context())
		first := startQuery(f, ctx, testQuery(1))
		synctest.Wait()
		cancel()
		if got := <-first; !errors.Is(got.err, context.Canceled) {
			t.Fatalf("unexpected result %v", got)
		}
		<-canceled
		second := startQuery(f, t.Context(), testQuery(2))
		synctest.Wait()
		close(old)
		synctest.Wait()
		third := startQuery(f, t.Context(), testQuery(3))
		synctest.Wait()
		close(release)
		for _, ch := range []<-chan testResult{second, third} {
			if got := <-ch; got.err != nil || got.r == nil {
				t.Fatalf("unexpected result %v", got)
			}
		}
		checkMetrics(t, f, 2, 1, 0)
	})
}

func TestSharedErrorAndClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		failed := errors.New("upstream failed")
		release := make(chan struct{})
		u := &testUpstream{exchange: func(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
			if q.Id <= 2 {
				<-release
				return nil, failed
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}}
		f := testForward(t, u)
		for i, want := range []error{failed, net.ErrClosed} {
			first := startQuery(f, t.Context(), testQuery(uint16(2*i+1)))
			second := startQuery(f, t.Context(), testQuery(uint16(2*i+2)))
			synctest.Wait()
			if i == 0 {
				close(release)
			} else if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			for _, ch := range []<-chan testResult{first, second} {
				if got := <-ch; !errors.Is(got.err, want) || got.r != nil {
					t.Fatalf("got %v, want %v", got, want)
				}
			}
		}
		if got := <-startQuery(f, t.Context(), testQuery(5)); !errors.Is(got.err, net.ErrClosed) {
			t.Fatalf("unexpected result %v", got)
		}
		checkMetrics(t, f, 2, 2, 0)
	})
}

func TestLateJoinerDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := &testUpstream{exchange: func(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(13 * time.Second):
				return new(dns.Msg).SetReply(q), nil
			}
		}}
		f := testForward(t, u)
		ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
		defer cancel()
		first := startQuery(f, ctx, testQuery(1))
		synctest.Wait()
		time.Sleep(9 * time.Second)
		late, stop := context.WithTimeout(t.Context(), 12*time.Second)
		defer stop()
		second := startQuery(f, late, testQuery(2))
		synctest.Wait()
		if got := <-first; !errors.Is(got.err, context.DeadlineExceeded) {
			t.Fatalf("unexpected first result %v", got)
		}
		if got := <-second; got.err != nil || got.r == nil || got.r.Id != 2 {
			t.Fatalf("unexpected late result %v", got)
		}
		checkMetrics(t, f, 1, 1, 0)
	})
}

func TestSharedTCPWithoutReuse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr, err := transport.NewTransport(transport.Opts{
			IdleTimeout: -1,
			DialFunc: func(context.Context) (net.Conn, error) {
				client, server := net.Pipe()
				go func() {
					defer server.Close()
					q, _, err := dnsutils.ReadMsgFromTCP(server)
					if err != nil {
						t.Error(err)
						return
					}
					time.Sleep(6 * time.Second)
					if _, err := dnsutils.WriteMsgToTCP(server, new(dns.Msg).SetReply(q)); err != nil {
						t.Error(err)
					}
				}()
				return client, nil
			},
			WriteFunc: dnsutils.WriteMsgToTCP,
			ReadFunc:  dnsutils.ReadMsgFromTCP,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer tr.Close()
		f := testForward(t, &upstreamWrapper{u: tr})
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		first := startQuery(f, ctx, testQuery(1))
		second := startQuery(f, ctx, testQuery(2))
		for _, ch := range []<-chan testResult{first, second} {
			if got := <-ch; got.err != nil || got.r == nil {
				t.Errorf("unexpected TCP result %v", got.err)
			}
		}
		checkMetrics(t, f, 1, 1, 0)
	})
}

func TestCanceledBeforeDispatch(t *testing.T) {
	u := &testUpstream{}
	f := testForward(t, u)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	q := query_context.NewContext(testQuery(1), nil)
	if _, err := f.forward(ctx, q); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	checkMetrics(t, f, 0, 0, 0)
}

func TestStalledQueryRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		u := &testUpstream{exchange: func(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
			if attempts.Add(1) == 1 {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return new(dns.Msg).SetReply(q), nil
		}}
		f := testForward(t, u)
		start := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), sharedQueryTimeout)
		defer cancel()
		first := startQuery(f, ctx, testQuery(1))
		synctest.Wait()
		time.Sleep(sharedQueryTimeout - time.Second)
		late := startQuery(f, t.Context(), testQuery(2))
		alsoLate := startQuery(f, t.Context(), testQuery(3))
		synctest.Wait()
		if got := <-first; !errors.Is(got.err, context.DeadlineExceeded) {
			t.Fatalf("unexpected first result %v", got)
		}
		for _, ch := range []<-chan testResult{late, alsoLate} {
			if got := <-ch; got.err != nil || got.r == nil {
				t.Fatalf("unexpected result %v", got)
			}
		}
		if elapsed := time.Since(start); elapsed != sharedQueryTimeout {
			t.Fatalf("renewed at %v", elapsed)
		}
		checkMetrics(t, f, 2, 2, 0)
	})
}

func TestCanceledTCPWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer server.Close()
		tr, err := transport.NewTransport(transport.Opts{
			IdleTimeout: -1,
			DialFunc:    func(context.Context) (net.Conn, error) { return client, nil },
			WriteFunc:   dnsutils.WriteMsgToTCP,
			ReadFunc:    dnsutils.ReadMsgFromTCP,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer tr.Close()
		f := testForward(t, &upstreamWrapper{u: tr})
		ctx, cancel := context.WithCancel(t.Context())
		result := startQuery(f, ctx, testQuery(1))
		synctest.Wait()
		cancel()
		if got := <-result; !errors.Is(got.err, context.Canceled) {
			t.Fatalf("unexpected result %v", got)
		}
		synctest.Wait()
		if n, err := server.Read(make([]byte, 1)); n != 0 || err == nil {
			t.Fatalf("write still active: n=%d, err=%v", n, err)
		}
	})
}

func TestCanceledLongWaiter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		u := &testUpstream{exchange: func(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
			if attempts.Add(1) <= 2 {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return new(dns.Msg).SetReply(q), nil
		}}
		f := testForward(t, u)
		ctx, cancel := context.WithTimeout(t.Context(), sharedQueryTimeout)
		defer cancel()
		first := startQuery(f, ctx, testQuery(1))
		synctest.Wait()
		long, stop := context.WithTimeout(t.Context(), time.Hour)
		abandoned := startQuery(f, long, testQuery(2))
		synctest.Wait()
		stop()
		if got := <-abandoned; !errors.Is(got.err, context.Canceled) {
			t.Fatalf("unexpected canceled result %v", got)
		}
		time.Sleep(sharedQueryTimeout - time.Second)
		late, finish := context.WithTimeout(t.Context(), sharedQueryTimeout+2*time.Second)
		defer finish()
		last := startQuery(f, late, testQuery(3))
		if got := <-first; !errors.Is(got.err, context.DeadlineExceeded) {
			t.Fatalf("unexpected first result %v", got)
		}
		if got := <-last; got.err != nil || got.r == nil || got.r.Id != 3 {
			t.Fatalf("unexpected last result %v, calls=%d", got, attempts.Load())
		}
	})
}
