package dnsproxy

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// fakeUpstream is a DNS server on a random port that counts the queries it
// receives. A silent one never answers, which is what a dead resolver looks
// like to the proxy: every query runs into the client timeout.
type fakeUpstream struct {
	addr   string
	server *dns.Server

	mu      sync.Mutex
	queries int
	// probes are the proxy's own queries for the root, which it sends to
	// find out whether the upstream is there at all
	probes int
	// ignored is a name that gets no answer, mangled one that gets an
	// answer cut short, from an upstream that answers everything else
	ignored string
	mangled string
}

func newFakeUpstream(t *testing.T, answer bool) *fakeUpstream {
	t.Helper()

	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	upstream := &fakeUpstream{addr: conn.LocalAddr().String()}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		name := r.Question[0].Name
		upstream.mu.Lock()
		if name == "." {
			upstream.probes++
		} else {
			upstream.queries++
		}
		ignored, mangled := upstream.ignored, upstream.mangled
		upstream.mu.Unlock()

		if !answer || name == ignored {
			return
		}
		response := new(dns.Msg)
		response.SetReply(r)
		response.Answer = append(response.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.IPv4(192, 0, 2, 1),
		})
		if name == mangled {
			// a record that ends before its data does
			packed, _ := response.Pack()
			_, _ = w.Write(packed[:len(packed)-2])
			return
		}
		_ = w.WriteMsg(response)
	})

	upstream.server = &dns.Server{PacketConn: conn, Handler: handler}
	started := make(chan struct{})
	upstream.server.NotifyStartedFunc = func() { close(started) }
	go func() { _ = upstream.server.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = upstream.server.Shutdown() })

	return upstream
}

func (f *fakeUpstream) queryCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.queries
}

// ignore makes the upstream leave queries for name unanswered, mangle makes
// it answer them with a message cut short.
func (f *fakeUpstream) ignore(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ignored = name
}

func (f *fakeUpstream) mangle(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mangled = name
}

func (f *fakeUpstream) probeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.probes
}

func newTestProxy(t *testing.T, upstreams ...string) *DNSProxy {
	t.Helper()
	return &DNSProxy{
		udpClient: &dns.Client{Timeout: 100 * time.Millisecond},
		tcpClient: &dns.Client{Net: "tcp", Timeout: 100 * time.Millisecond},
		cache:     testCache(t),
		upstream:  upstreams,
	}
}

func lookup(t *testing.T, proxy *DNSProxy, name string) *dns.Msg {
	t.Helper()
	query := new(dns.Msg)
	query.SetQuestion(name, dns.TypeA)
	response, err := proxy.Lookup(query)
	if err != nil {
		t.Fatalf("lookup of %s failed: %v", name, err)
	}
	return response
}

// A dead first upstream must not cost every single query its timeout: after
// the first failure it is skipped until its cooldown has passed.
func TestLookupSkipsAFailingUpstream(t *testing.T) {
	dead := newFakeUpstream(t, false)
	alive := newFakeUpstream(t, true)
	proxy := newTestProxy(t, dead.addr, alive.addr)

	lookup(t, proxy, "first.example.com.")
	if dead.queryCount() != 1 {
		t.Fatalf("the dead upstream saw %d queries, want 1", dead.queryCount())
	}

	for _, name := range []string{"second.example.com.", "third.example.com."} {
		lookup(t, proxy, name)
	}

	if got := dead.queryCount(); got != 1 {
		t.Errorf("the dead upstream saw %d queries, want 1: it must be skipped during its cooldown", got)
	}
	if got := alive.queryCount(); got != 3 {
		t.Errorf("the working upstream answered %d queries, want 3", got)
	}
}

// Once the cooldown has passed the upstream is tried again, otherwise a
// resolver that comes back would stay unused until the next restart.
func TestLookupRetriesAfterTheCooldown(t *testing.T) {
	previous := upstreamCooldown
	upstreamCooldown = time.Millisecond
	t.Cleanup(func() { upstreamCooldown = previous })

	dead := newFakeUpstream(t, false)
	alive := newFakeUpstream(t, true)
	proxy := newTestProxy(t, dead.addr, alive.addr)

	lookup(t, proxy, "first.example.com.")
	time.Sleep(5 * time.Millisecond)
	lookup(t, proxy, "second.example.com.")

	if got := dead.queryCount(); got != 2 {
		t.Errorf("the recovered upstream saw %d queries, want 2", got)
	}
}

// With every upstream in its cooldown, answering slowly still beats not
// answering at all.
func TestOrderedUpstreamsKeepsAllUpstreams(t *testing.T) {
	proxy := newTestProxy(t, "192.0.2.1", "192.0.2.2")
	proxy.markFailed("192.0.2.1")
	proxy.markFailed("192.0.2.2")

	if got := proxy.orderedUpstreams(); len(got) != 2 {
		t.Errorf("orderedUpstreams() = %q, want both upstreams", got)
	}
}

func TestOrderedUpstreamsPutsFailingOnesLast(t *testing.T) {
	proxy := newTestProxy(t, "192.0.2.1", "192.0.2.2", "192.0.2.3")
	proxy.markFailed("192.0.2.1")

	got := proxy.orderedUpstreams()
	want := []string{"192.0.2.2", "192.0.2.3", "192.0.2.1"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("orderedUpstreams() = %q, want %q", got, want)
		}
	}
}

// A successful answer clears an earlier failure, so a resolver that flaps
// does not stay at the back of the queue forever.
func TestSuccessClearsAFailure(t *testing.T) {
	proxy := newTestProxy(t, "192.0.2.1", "192.0.2.2")
	proxy.markFailed("192.0.2.1")
	proxy.markHealthy("192.0.2.1")

	if got := proxy.orderedUpstreams()[0]; got != "192.0.2.1" {
		t.Errorf("first upstream is %q, want 192.0.2.1", got)
	}
}

func TestUpstreamAddr(t *testing.T) {
	tests := []struct {
		upstream string
		want     string
	}{
		{upstream: "192.0.2.1", want: "192.0.2.1:53"},
		{upstream: "192.0.2.1:5353", want: "192.0.2.1:5353"},
		{upstream: "2001:db8::1", want: "[2001:db8::1]:53"},
		{upstream: "[2001:db8::1]:5353", want: "[2001:db8::1]:5353"},
		{upstream: "dns.example.com", want: "dns.example.com:53"},
	}

	for _, tt := range tests {
		t.Run(tt.upstream, func(t *testing.T) {
			if got := upstreamAddr(tt.upstream); got != tt.want {
				t.Errorf("upstreamAddr(%q) = %q, want %q", tt.upstream, got, tt.want)
			}
		})
	}
}

// tryLookup is lookup for a query that may fail.
func tryLookup(proxy *DNSProxy, name string) (*dns.Msg, error) {
	query := new(dns.Msg)
	query.SetQuestion(name, dns.TypeA)
	return proxy.Lookup(query)
}

// The names are chosen by the clients. A name the first upstream is slow to
// resolve must cost only the query for that name: were the upstream passed
// over for it, one client could move everybody to the next upstream - which
// may be a public resolver behind a filtering or an internal one.
func TestASlowNameDoesNotFailTheUpstreamForEverybody(t *testing.T) {
	first := newFakeUpstream(t, true)
	first.ignore("slow.example.com.")
	second := newFakeUpstream(t, true)
	proxy := newTestProxy(t, first.addr, second.addr)

	lookup(t, proxy, "slow.example.com.") // answered by the second, after the timeout
	if first.probeCount() != 1 {
		t.Errorf("the first upstream was probed %d times after the timeout, want once", first.probeCount())
	}

	lookup(t, proxy, "intranet.example.com.")
	if first.queryCount() != 2 || second.queryCount() != 1 {
		t.Errorf("after one slow name the first upstream saw %d queries and the second %d, want 2 and 1: the first is still the one to ask",
			first.queryCount(), second.queryCount())
	}
}

// The same for an answer that cannot be parsed: resolvers relay records as
// they got them, and whoever runs the zone decides what is in them.
func TestAnUnparsableAnswerDoesNotFailTheUpstreamForEverybody(t *testing.T) {
	first := newFakeUpstream(t, true)
	first.mangle("odd.example.com.")
	second := newFakeUpstream(t, true)
	proxy := newTestProxy(t, first.addr, second.addr)

	lookup(t, proxy, "odd.example.com.") // the next upstream is asked for this name
	if second.queryCount() != 1 {
		t.Fatalf("the second upstream saw %d queries, want the one the first could not answer", second.queryCount())
	}

	lookup(t, proxy, "intranet.example.com.")
	if first.queryCount() != 2 || second.queryCount() != 1 {
		t.Errorf("after one unparsable answer the first upstream saw %d queries and the second %d, want 2 and 1",
			first.queryCount(), second.queryCount())
	}
	if first.probeCount() != 0 {
		t.Error("an upstream that answered was probed")
	}
}

// An upstream that refuses the connection is not there: no probe is needed
// to pass it over.
func TestARefusingUpstreamIsPassedOver(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := conn.LocalAddr().String()
	_ = conn.Close()

	alive := newFakeUpstream(t, true)
	proxy := newTestProxy(t, closed, alive.addr)
	proxy.udpClient.Timeout = 2 * time.Second

	start := time.Now()
	lookup(t, proxy, "first.example.com.")
	if waited := time.Since(start); waited > time.Second {
		t.Errorf("the refusal took %v to notice", waited)
	}
	if got := proxy.orderedUpstreams(); got[0] != alive.addr {
		t.Errorf("upstream order is %v, want the refusing one last", got)
	}
}

// Many queries that time out together cause one probe, not one each.
func TestQueriesTimingOutTogetherProbeOnce(t *testing.T) {
	first := newFakeUpstream(t, true)
	first.ignore("slow.example.com.")
	proxy := newTestProxy(t, first.addr)

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = tryLookup(proxy, "slow.example.com.")
		}()
	}
	wg.Wait()

	if got := first.probeCount(); got != 1 {
		t.Errorf("ten queries timing out together caused %d probes, want 1", got)
	}
}
