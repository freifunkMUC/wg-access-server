package dnsproxy

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

// upstreamCooldown is how long an upstream that failed is passed over. Long
// enough that a dead resolver does not cost every client another timeout,
// short enough to pick it up again quickly once it is back. A var so tests
// can shorten it.
var upstreamCooldown = 30 * time.Second

// DefaultCacheSize bounds how many responses are cached unless the operator
// configures another size. The cache is filled by whatever the VPN clients
// ask for, so it needs a limit: without one a client can grow it without end
// by querying random names. Least recently used entries are dropped once it
// is full.
const DefaultCacheSize = 10000

// maxCacheBytes bounds what the cached responses take together. The number
// of entries alone does not bound the memory: a response may be 64 KiB, and
// the clients decide which names are asked. 16 MiB hold the default number
// of ordinary responses several times over.
const maxCacheBytes = 16 << 20

// maxCacheTTL is the longest a response is kept, whatever its records say.
const maxCacheTTL = 24 * time.Hour

// cacheEntryOverhead is what an entry takes besides its key and its
// response: the bookkeeping of the map and the list, roughly.
const cacheEntryOverhead = 160

// cachedResponse is a cached upstream response together with the time it
// stops being valid. The expiry is per entry because it comes from the TTLs
// of the records in that response.
//
// The response is kept as it goes over the wire, with names compressed. The
// parsed form takes many times that - every record carries its name as a
// string of its own - by a factor the sender of the records controls.
type cachedResponse struct {
	wire      []byte
	storedAt  time.Time
	expiresAt time.Time
}

func (c cachedResponse) size(key string) int {
	return len(key) + len(c.wire) + cacheEntryOverhead
}

// responseCache keeps the least recently used responses, bounded by their
// number and by the bytes they take.
type responseCache struct {
	entries *lru.Cache[string, cachedResponse]

	// mu guards bytes, and with it everything that adds or removes entries
	mu       sync.Mutex
	bytes    int
	maxBytes int
}

func newResponseCache(size int) (*responseCache, error) {
	cache := &responseCache{maxBytes: maxCacheBytes}
	// called for every entry that leaves, from the calls below that hold mu
	entries, err := lru.NewWithEvict(size, func(key string, entry cachedResponse) {
		cache.bytes -= entry.size(key)
	})
	if err != nil {
		return nil, err
	}
	cache.entries = entries
	return cache, nil
}

// Get returns the entry for key and counts as a use of it.
func (c *responseCache) Get(key string) (cachedResponse, bool) {
	return c.entries.Get(key)
}

// Len is the number of entries.
func (c *responseCache) Len() int {
	return c.entries.Len()
}

// Remove drops the entry for key.
func (c *responseCache) Remove(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries.Remove(key)
}

// put stores a response until expiresAt, and drops the least recently used
// entries until the cache is within its bounds again. A response that
// cannot be put into wire form is not stored.
func (c *responseCache) put(key string, response *dns.Msg, expiresAt time.Time) {
	// A copy of the header: compression is for the stored form only. The
	// OPT record is left out, it belongs to the exchange with the upstream.
	stored := *response
	stored.Compress = true
	stored.Extra = withoutOPT(response.Extra)
	packed, err := stored.Pack()
	if err != nil {
		logrus.Debugf("not caching dns response for %s: %v", prettyPrintMsg(response), err)
		return
	}
	// Pack returns a buffer sized for the uncompressed message, which can
	// be many times the message: keep a copy of the exact size.
	wire := make([]byte, len(packed))
	copy(wire, packed)
	entry := cachedResponse{wire: wire, storedAt: time.Now(), expiresAt: expiresAt}

	c.mu.Lock()
	defer c.mu.Unlock()
	// replacing an entry does not count as one leaving
	if old, found := c.entries.Peek(key); found {
		c.bytes -= old.size(key)
	}
	c.entries.Add(key, entry)
	c.bytes += entry.size(key)
	for c.bytes > c.maxBytes {
		if _, _, removed := c.entries.RemoveOldest(); !removed {
			break
		}
	}
}

// message returns the response of an entry with the TTLs of its records
// counted down by the time it has been in the cache.
func (c cachedResponse) message() (*dns.Msg, error) {
	response := new(dns.Msg)
	if err := response.Unpack(c.wire); err != nil {
		return nil, err
	}
	age := uint32(time.Since(c.storedAt) / time.Second)
	for _, rrs := range [][]dns.RR{response.Answer, response.Ns, response.Extra} {
		for _, rr := range rrs {
			header := rr.Header()
			if header.Rrtype == dns.TypeOPT {
				continue
			}
			header.Ttl -= min(age, header.Ttl)
		}
	}
	return response, nil
}

type DNSProxy struct {
	udpClient *dns.Client
	tcpClient *dns.Client
	cache     *responseCache
	upstream  []string

	// limiter bounds the queries waiting for an upstream, tcpRetries the
	// ones among them that are being asked again over TCP. Nil: no bound.
	limiter    *queryLimiter
	tcpRetries chan struct{}

	// failedAt remembers when an upstream last failed, so the next queries
	// skip it instead of waiting for its timeout again. answeredAt is when
	// it last gave an answer, to a query or to a probe.
	mu         sync.Mutex
	failedAt   map[string]time.Time
	answeredAt map[string]time.Time
	// probeMu lets one probe run at a time: the queries that time out
	// together wait for its result instead of each sending their own.
	probeMu sync.Mutex
}

// ServeDNS is called by the mux from the listening servers.
func (d *DNSProxy) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	defer func() {
		if err := recover(); err != nil {
			logrus.Errorf("dns server panic handled: %v\n%s", err, string(debug.Stack()))
			dns.HandleFailed(w, r)
		}
	}()

	logrus.Debugf("dns query: %s", prettyPrintMsg(r))

	switch r.Opcode {
	case dns.OpcodeQuery:
		if rcode := checkQuery(r); rcode != dns.RcodeSuccess {
			m := new(dns.Msg)
			m.SetRcode(r, rcode)
			setReplyEDNS(m, r)
			if err := w.WriteMsg(m); err != nil {
				logrus.Debugf("failed write response for client with error: %s", err.Error())
			}
			return
		}
		m, err := d.lookup(upstreamQuery(r), sourceOf(w.RemoteAddr()))
		if errors.Is(err, errBusy) {
			// SERVFAIL, not REFUSED: nothing is wrong with the query or
			// with who sent it, and asking again in a moment will work -
			// which is what a resolver takes SERVFAIL to mean.
			if d.limiter.shouldWarn() {
				logrus.Warnf("too many DNS queries are waiting for the upstream servers, answering some with SERVFAIL (the last one came from %s)", sourceOf(w.RemoteAddr()))
			}
			HandleFailed(w, r)
			return
		}
		if err != nil {
			logrus.Errorf("failed lookup record with error: %s\n%s", err.Error(), r)
			HandleFailed(w, r)
			return
		}
		// SetReply adopts the client's header (id, question, rd/cd bits) but
		// also resets the response code to NOERROR, which would turn an
		// upstream NXDOMAIN into an empty NOERROR answer and hide SERVFAIL
		// and REFUSED from the client. Put the upstream's code back.
		rcode := m.Rcode
		m.SetReply(r)
		m.Rcode = rcode
		setReplyEDNS(m, r)
		truncateIfRequired(m, r, w.RemoteAddr().Network())
		err = w.WriteMsg(m)
		if err != nil {
			logrus.Errorf("failed write response for client with error: %s\n%s", err.Error(), r)
			return
		}
	default:
		m := &dns.Msg{}
		m.SetReply(r)
		err := w.WriteMsg(m)
		if err != nil {
			logrus.Errorf("failed write response for client with error: %s\n%s", err.Error(), r)
			return
		}
	}

}

// Lookup first checks the cache for a matching response, and if unsuccessful queries the upstream resolvers.
func (d *DNSProxy) Lookup(m *dns.Msg) (*dns.Msg, error) {
	return d.lookup(m, netip.Addr{})
}

// lookup is Lookup for a query that came from source, which decides whether
// it may still wait for an upstream. What the cache answers is not limited.
func (d *DNSProxy) lookup(m *dns.Msg, source netip.Addr) (*dns.Msg, error) {
	key := makekey(m)

	// check the cache first, unless caching is turned off
	if d.cache != nil {
		if entry, found := d.cache.Get(key); found {
			if time.Now().Before(entry.expiresAt) {
				if response, err := entry.message(); err == nil {
					logrus.Debugf("dns cache hit %s", prettyPrintMsg(m))
					return response, nil
				}
			}
			// The LRU has no janitor of its own, so drop what has expired
			// when we come across it.
			d.cache.Remove(key)
		}
	}

	release, ok := d.limiter.acquire(source)
	if !ok {
		return nil, errBusy
	}
	defer release()

	// fallback to upstream exchange
	var response *dns.Msg
	var firstErr error
	for _, upstream := range d.orderedUpstreams() {
		resp, err := d.exchange(m, upstream)
		if err != nil {
			// not the upstream's failure, and not worth a line per query
			if errors.Is(err, errBusy) {
				return nil, err
			}
			logrus.Warnf("DNS lookup failed for upstream %s: %v", upstream, err)
			d.judgeUpstream(upstream, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		d.markHealthy(upstream)
		response = resp
		break
	}
	if response == nil {
		if firstErr != nil {
			return nil, fmt.Errorf("no response from upstream servers: %w", firstErr)
		}
		return nil, fmt.Errorf("no upstream servers configured")
	}

	d.cacheResponse(key, response)

	return response, nil
}

// exchange sends the query to one upstream, retrying over TCP when the
// response comes back truncated.
func (d *DNSProxy) exchange(m *dns.Msg, upstream string) (*dns.Msg, error) {
	target := upstreamAddr(upstream)

	response, _, err := d.udpClient.Exchange(m, target)
	if err != nil {
		return nil, err
	}
	if !answers(response, m) {
		return nil, errWrongAnswer
	}
	if !response.Truncated {
		return response, nil
	}

	// Only these exchanges can bring in a response of up to 64 KiB, which
	// takes megabytes while it is being handled.
	if d.tcpRetries != nil {
		select {
		case d.tcpRetries <- struct{}{}:
			defer func() { <-d.tcpRetries }()
		default:
			return nil, errBusy
		}
	}

	response, _, err = d.tcpClient.Exchange(m, target)
	if err != nil {
		return nil, fmt.Errorf("retry over TCP failed: %w", err)
	}
	if !answers(response, m) {
		return nil, errWrongAnswer
	}
	return response, nil
}

// errWrongAnswer is a response that is not about what was asked.
var errWrongAnswer = errors.New("the response answers another question")

// answers reports whether the response is one to the query: a response, with
// the same name, type and class. The client library compares the id only, which leaves an
// answer about another name to be cached under the one that was asked.
func answers(response, query *dns.Msg) bool {
	if !response.Response || len(response.Question) != 1 || len(query.Question) != 1 {
		return false
	}
	got, asked := response.Question[0], query.Question[0]
	return got.Qtype == asked.Qtype && got.Qclass == asked.Qclass && strings.EqualFold(got.Name, asked.Name)
}

// upstreamAddr adds the default DNS port to an upstream that does not name
// one, so "192.0.2.1", "192.0.2.1:5353", "2001:db8::1" and "[2001:db8::1]:5353"
// all work.
func upstreamAddr(upstream string) string {
	if _, _, err := net.SplitHostPort(upstream); err == nil {
		return upstream
	}
	return net.JoinHostPort(upstream, "53")
}

// orderedUpstreams returns the upstreams to try, in order: the ones that are
// not in their cooldown first, the rest behind them. Failing upstreams are
// passed over rather than dropped - when every upstream is in its cooldown,
// answering slowly still beats answering not at all.
func (d *DNSProxy) orderedUpstreams() []string {
	d.mu.Lock()
	defer d.mu.Unlock()

	healthy := make([]string, 0, len(d.upstream))
	var cooling []string
	for _, upstream := range d.upstream {
		if failed, ok := d.failedAt[upstream]; ok && time.Since(failed) < upstreamCooldown {
			cooling = append(cooling, upstream)
			continue
		}
		healthy = append(healthy, upstream)
	}
	return append(healthy, cooling...)
}

// probeTimeout is how long an upstream has to answer the probe that decides
// whether it is passed over. A var so tests can shorten it.
var probeTimeout = 2 * time.Second

// judgeUpstream decides whether a failed exchange counts against the
// upstream for everybody. One query failing does not: the names are chosen
// by the clients, and a name can be slow to resolve or come with a record
// that cannot be parsed while the resolver is perfectly well. Passing it
// over for that would let one client move all the others to the next
// upstream, which may answer differently.
//
// Only an upstream that cannot be reached is passed over: one that refuses
// the connection, or one that, after a network error, does not answer a
// query of the proxy's own either.
func (d *DNSProxy) judgeUpstream(upstream string, err error) {
	var netErr net.Error
	if !errors.As(err, &netErr) {
		// it answered: with something unusable, but it is there
		return
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		d.markFailed(upstream)
		return
	}

	d.probeMu.Lock()
	defer d.probeMu.Unlock()
	d.mu.Lock()
	failed, cooling := d.failedAt[upstream]
	answered := d.answeredAt[upstream]
	d.mu.Unlock()
	// settled while waiting for the probe before this one, or just now by
	// an answer to somebody else
	if (cooling && time.Since(failed) < upstreamCooldown) || time.Since(answered) < probeTimeout {
		return
	}

	// The root's name servers: every resolver has them at hand, and any
	// response will do - a refusal comes from a resolver that is there.
	probe := new(dns.Msg)
	probe.SetQuestion(".", dns.TypeNS)
	client := &dns.Client{Timeout: min(probeTimeout, d.udpClient.Timeout)}
	if _, _, err := client.Exchange(probe, upstreamAddr(upstream)); err != nil && errors.As(err, &netErr) {
		d.markFailed(upstream)
		return
	}
	d.markHealthy(upstream)
}

func (d *DNSProxy) markFailed(upstream string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failedAt == nil {
		d.failedAt = map[string]time.Time{}
	}
	d.failedAt[upstream] = time.Now()
}

func (d *DNSProxy) markHealthy(upstream string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.failedAt, upstream)
	if d.answeredAt == nil {
		d.answeredAt = map[string]time.Time{}
	}
	d.answeredAt[upstream] = time.Now()
}

// cacheResponse stores a response using the minimum TTL across all of its
// records so the cache never serves a record past its TTL. A minimum TTL of 0
// means the response must not be cached at all (e.g. DNS failover setups rely
// on that).
func (d *DNSProxy) cacheResponse(key string, response *dns.Msg) {
	if d.cache == nil {
		return
	}
	if len(response.Answer) == 0 {
		return
	}
	if ttl := minTTL(response); ttl > 0 {
		logrus.Debugf("caching dns response for %s for %v", prettyPrintMsg(response), ttl)
		d.cache.put(key, response, time.Now().Add(min(ttl, maxCacheTTL)))
	} else {
		logrus.Debugf("not caching dns response for %s: minimum record TTL is 0", prettyPrintMsg(response))
	}
}

// minTTL returns the minimum TTL across all records in the message (Answer,
// Ns and Extra sections), or 0 if the message contains no such records.
// OPT pseudo-records are ignored because their header TTL field encodes
// extended RCODE and flags rather than a time to live.
func minTTL(m *dns.Msg) time.Duration {
	min := uint32(math.MaxUint32)
	found := false
	for _, rrs := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range rrs {
			if rr.Header().Rrtype == dns.TypeOPT {
				continue
			}
			ttl := rr.Header().Ttl
			// RFC 2181, section 8: a TTL with the top bit set counts as 0
			if ttl > math.MaxInt32 {
				ttl = 0
			}
			if ttl < min {
				min = ttl
			}
			found = true
		}
	}
	if !found {
		return 0
	}
	return time.Duration(min) * time.Second
}

// checkQuery says with which response code a query is turned away before it
// is looked up, RcodeSuccess for none. The proxy resolves names for its
// clients; it does not hand on what is addressed to the resolver itself.
func checkQuery(r *dns.Msg) int {
	var opt *dns.OPT
	for _, rr := range r.Extra {
		if found, ok := rr.(*dns.OPT); ok {
			// RFC 6891, section 6.1.1: more than one OPT record
			if opt != nil {
				return dns.RcodeFormatError
			}
			opt = found
		}
	}
	if opt != nil && opt.Version() != 0 {
		return dns.RcodeBadVers
	}

	question := r.Question[0]
	// Other classes are not names to resolve: CHAOS asks a resolver about
	// itself - its version, its host name, with some its own upstreams.
	if question.Qclass != dns.ClassINET {
		return dns.RcodeRefused
	}
	// zone transfers are between a zone's servers
	if question.Qtype == dns.TypeAXFR || question.Qtype == dns.TypeIXFR {
		return dns.RcodeRefused
	}
	return dns.RcodeSuccess
}

// upstreamQuery builds the query that goes to the upstream for a client's
// query. Nothing but the question is taken over as it is: the answer is
// cached for every client, so it must not depend on anything else one of
// them sent - an id it chose, a client subnet, a cookie, a second OPT
// record, records in the other sections, recursion switched off.
//
// What a validating client needs is carried over: CD, AD and DO. They are
// part of the cache key.
func upstreamQuery(r *dns.Msg) *dns.Msg {
	query := new(dns.Msg)
	query.Id = dns.Id()
	query.Question = []dns.Question{r.Question[0]}
	query.RecursionDesired = true
	query.CheckingDisabled = r.CheckingDisabled
	query.AuthenticatedData = r.AuthenticatedData
	query.SetEdns0(upstreamUDPSize, wantsDNSSEC(r))
	return query
}

// upstreamUDPSize is the EDNS buffer size the proxy announces, to the
// upstream and to its clients: https://dnsflagday.net/2020/
const upstreamUDPSize = 1232

// wantsDNSSEC reports whether the query has the DO bit set. Every OPT record
// counts, not only the last one, which is all IsEdns0 looks at.
func wantsDNSSEC(m *dns.Msg) bool {
	for _, rr := range m.Extra {
		if opt, ok := rr.(*dns.OPT); ok && opt.Do() {
			return true
		}
	}
	return false
}

// setReplyEDNS replaces the upstream's OPT record in a reply by one of the
// proxy's own, and only for a client that sent one. The upstream's belongs
// to the exchange with the upstream: its options - a cookie, for one - are
// not for the client, let alone for the next one served from the cache.
func setReplyEDNS(reply, query *dns.Msg) {
	reply.Extra = withoutOPT(reply.Extra)

	if query.IsEdns0() == nil {
		// an extended response code cannot be said without an OPT record
		if reply.Rcode > 0xF {
			reply.Rcode = dns.RcodeServerFailure
		}
		return
	}
	reply.SetEdns0(upstreamUDPSize, wantsDNSSEC(query))
}

// truncateIfRequired fits the reply to what the client can take and
// compresses its names, as resolvers do: without that a reply is several
// times the size it arrived in.
//
// Over UDP the limit is what the client offered, and never more than the
// proxy offers itself: a larger packet would be fragmented inside the
// tunnel. Whoever is cut short asks again over TCP.
func truncateIfRequired(response *dns.Msg, original *dns.Msg, transport string) {
	size := dns.MinMsgSize
	if transport == "tcp" {
		size = dns.MaxMsgSize
	} else if opt := original.IsEdns0(); opt != nil {
		size = min(int(opt.UDPSize()), upstreamUDPSize)
	}
	logrus.Debugf("truncating to %d", size)
	response.Truncate(size)
	response.Compress = true
}

// withoutOPT returns the records without OPT records, in a slice of its own.
func withoutOPT(records []dns.RR) []dns.RR {
	kept := make([]dns.RR, 0, len(records))
	for _, rr := range records {
		if rr.Header().Rrtype != dns.TypeOPT {
			kept = append(kept, rr)
		}
	}
	return kept
}
