package dnsproxy

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// clientRecorder is a responseRecorder for a client with an address of its
// choosing.
type clientRecorder struct {
	responseRecorder
	addr net.Addr
}

func (r *clientRecorder) RemoteAddr() net.Addr { return r.addr }

func udpClient(address string) net.Addr {
	return &net.UDPAddr{IP: net.ParseIP(address), Port: 40000}
}

// serveFrom sends a query for name through the proxy as the client at addr
// and returns the response code.
func serveFrom(proxy *DNSProxy, addr net.Addr, name string) int {
	query := new(dns.Msg)
	query.SetQuestion(name, dns.TypeA)
	recorder := &clientRecorder{addr: addr}
	proxy.ServeDNS(recorder, query)
	if recorder.msg == nil {
		return -1
	}
	return recorder.msg.Rcode
}

// waitForQueries waits until the upstream has seen that many queries.
func waitForQueries(t *testing.T, upstream *fakeUpstream, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for upstream.queryCount() < want {
		if time.Now().After(deadline) {
			t.Fatalf("the upstream saw %d queries, want %d", upstream.queryCount(), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// slowProxy is a proxy whose only upstream never answers, so that every
// query stays in flight until the timeout, with the given limits.
func slowProxy(t *testing.T, maxTotal, maxPerSource int) (*DNSProxy, *fakeUpstream) {
	t.Helper()
	upstream := newFakeUpstream(t, false)
	proxy := newTestProxy(t, upstream.addr)
	proxy.udpClient.Timeout = 2 * time.Second
	proxy.limiter = newQueryLimiter(maxTotal, maxPerSource)
	return proxy, upstream
}

// A client that has as many queries waiting for the upstream as one address
// may have gets SERVFAIL for the next one at once, and that one never
// reaches the upstream. Other clients are not affected, and neither is what
// the cache can answer.
func TestQueriesInFlightAreLimitedPerSource(t *testing.T) {
	proxy, upstream := slowProxy(t, 100, 3)
	flooding, other := udpClient("10.44.0.2"), udpClient("10.44.0.3")

	key, cached := responseWithTTL("cached.example.com.", 300)
	proxy.cacheResponse(key, cached)

	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			serveFrom(proxy, flooding, fmt.Sprintf("slow%d.example.com.", i))
		}()
	}
	waitForQueries(t, upstream, 3)

	start := time.Now()
	if rcode := serveFrom(proxy, flooding, "one-too-many.example.com."); rcode != dns.RcodeServerFailure {
		t.Errorf("the query over the limit was answered with %s, want SERVFAIL", dns.RcodeToString[rcode])
	}
	if waited := time.Since(start); waited > time.Second {
		t.Errorf("the query over the limit was answered after %v, want at once", waited)
	}
	if got := upstream.queryCount(); got != 3 {
		t.Errorf("the upstream saw %d queries, want 3: the one over the limit must not be sent", got)
	}

	if rcode := serveFrom(proxy, flooding, "cached.example.com."); rcode != dns.RcodeSuccess {
		t.Errorf("a cached name was answered with %s for the client at its limit", dns.RcodeToString[rcode])
	}

	// another client's query is sent on; it fails later, with the upstream
	wg.Add(1)
	go func() {
		defer wg.Done()
		serveFrom(proxy, other, "other.example.com.")
	}()
	waitForQueries(t, upstream, 4)

	// and once its queries are done, the first client is served again
	wg.Wait()
	wg.Add(1)
	go func() {
		defer wg.Done()
		serveFrom(proxy, flooding, "again.example.com.")
	}()
	waitForQueries(t, upstream, 5)
	wg.Wait()

	if proxy.limiter.total != 0 || len(proxy.limiter.bySource) != 0 {
		t.Errorf("after all queries the limiter still counts %d in flight, %d sources", proxy.limiter.total, len(proxy.limiter.bySource))
	}
}

// All clients together are bounded as well: source addresses are cheap for
// somebody with a network routed through a device.
func TestQueriesInFlightAreLimitedInTotal(t *testing.T) {
	proxy, upstream := slowProxy(t, 4, 2)

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			serveFrom(proxy, udpClient(fmt.Sprintf("10.44.0.%d", 2+i/2)), fmt.Sprintf("slow%d.example.com.", i))
		}()
	}
	waitForQueries(t, upstream, 4)

	if rcode := serveFrom(proxy, udpClient("10.44.0.99"), "one-too-many.example.com."); rcode != dns.RcodeServerFailure {
		t.Errorf("the query over the limit was answered with %s, want SERVFAIL", dns.RcodeToString[rcode])
	}
	if got := upstream.queryCount(); got != 4 {
		t.Errorf("the upstream saw %d queries, want 4", got)
	}
	wg.Wait()
}

// The limits as the server sets them must not be felt in normal use, also
// when many clients share one address - a site behind a router that
// translates addresses: a burst of several hundred lookups from it, far more
// than a few browsers starting at once, is answered completely.
func TestQueriesInFlightLimitLeavesABurstAlone(t *testing.T) {
	upstream := newFakeUpstream(t, true)
	proxy := newTestProxy(t, upstream.addr)
	proxy.udpClient.Timeout = 5 * time.Second
	proxy.limiter = newQueryLimiter(maxQueriesInFlight, maxQueriesInFlightPerSource)
	site := udpClient("10.44.0.2")

	const clients, lookups = 20, 30
	failed := make(chan string, clients*lookups)
	var wg sync.WaitGroup
	for client := 0; client < clients; client++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < lookups; i++ {
				name := fmt.Sprintf("host%d-%d.example.com.", client, i)
				if rcode := serveFrom(proxy, site, name); rcode != dns.RcodeSuccess {
					failed <- name
				}
			}
		}()
	}
	wg.Wait()
	close(failed)

	if len(failed) != 0 {
		t.Errorf("%d of %d lookups from one address were not answered", len(failed), clients*lookups)
	}
}

// Only a response that did not fit into a UDP packet is asked for again over
// TCP, and only that way can 64 KiB come in at once. Few of those are
// handled at a time; the rest is told to come back.
func TestTCPRetriesAreLimited(t *testing.T) {
	const name = "big.example.com."
	upstream := newTXTUpstream(t, map[string][]string{name: txtChunks(3000)})
	proxy := newTestProxy(t, upstream)
	proxy.udpClient.Timeout = 2 * time.Second
	proxy.tcpClient.Timeout = 2 * time.Second
	proxy.tcpRetries = make(chan struct{}, 1)

	query := new(dns.Msg)
	query.SetQuestion(name, dns.TypeTXT)

	proxy.tcpRetries <- struct{}{} // one retry is under way
	if _, err := proxy.Lookup(upstreamQuery(query)); !errors.Is(err, errBusy) {
		t.Fatalf("a second retry over TCP was not turned away: %v", err)
	}
	if len(proxy.failedAt) != 0 {
		t.Error("the upstream was marked as failing for a query that was never sent")
	}

	<-proxy.tcpRetries
	response, err := proxy.Lookup(upstreamQuery(query))
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Answer) != 1 || len(proxy.tcpRetries) != 0 {
		t.Errorf("the retry brought %d answers and left %d places taken", len(response.Answer), len(proxy.tcpRetries))
	}
}
