package dnsproxy

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

// A query that the cache cannot answer waits for an upstream, for up to the
// timeout of each one, and holds a goroutine, a socket and its messages
// while it does. How many arrive is up to the VPN clients, so how many may
// wait at once is bounded: without a bound, queries for names that are slow
// to resolve use up the server's file descriptors and then its memory.
const (
	// maxQueriesInFlight is the bound for all clients together. Each waiting
	// query takes one file descriptor and some 15 KiB.
	maxQueriesInFlight = 512
	// maxQueriesInFlightPerSource is the bound for one source address, so
	// that one client cannot take every place. It is far above what a
	// client reaches in normal use, also when a whole site is behind the
	// address: queries are answered in milliseconds, and 128 at the same
	// moment are thousands a second.
	maxQueriesInFlightPerSource = 128
	// maxTCPRetriesInFlight bounds the queries that are asked again over
	// TCP because the response did not fit into a UDP packet.
	maxTCPRetriesInFlight = 8
)

// errBusy says that a query was not sent on because too many are waiting.
var errBusy = errors.New("too many queries are waiting for the upstream servers")

// queryLimiter counts the queries waiting for an upstream, in total and by
// the address they came from. A nil limiter bounds nothing.
type queryLimiter struct {
	maxTotal     int
	maxPerSource int

	mu       sync.Mutex
	total    int
	bySource map[netip.Addr]int
	warnedAt time.Time
}

func newQueryLimiter(maxTotal, maxPerSource int) *queryLimiter {
	return &queryLimiter{maxTotal: maxTotal, maxPerSource: maxPerSource, bySource: map[netip.Addr]int{}}
}

// acquire takes a place for a query from source. It does not wait for one:
// when there is none, ok is false. Otherwise release gives the place back.
func (l *queryLimiter) acquire(source netip.Addr) (release func(), ok bool) {
	if l == nil {
		return func() {}, true
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= l.maxTotal || l.bySource[source] >= l.maxPerSource {
		return nil, false
	}
	l.total++
	l.bySource[source]++

	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.total--
		if l.bySource[source]--; l.bySource[source] <= 0 {
			delete(l.bySource, source)
		}
	}, true
}

// shouldWarn reports whether it is time to say that queries are turned
// away: once a minute, not once per query.
func (l *queryLimiter) shouldWarn() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if time.Since(l.warnedAt) < time.Minute {
		return false
	}
	l.warnedAt = time.Now()
	return true
}

// sourceOf is the address a query came from, without the port. The zero
// address stands for a source that has none.
func sourceOf(addr net.Addr) netip.Addr {
	switch a := addr.(type) {
	case *net.UDPAddr:
		return a.AddrPort().Addr().Unmap()
	case *net.TCPAddr:
		return a.AddrPort().Addr().Unmap()
	}
	return netip.Addr{}
}
