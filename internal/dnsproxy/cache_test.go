package dnsproxy

import (
	"fmt"
	"math"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func responseWithTTL(name string, ttl uint32) (string, *dns.Msg) {
	query := new(dns.Msg)
	query.SetQuestion(name, dns.TypeA)
	response := new(dns.Msg)
	response.SetReply(query)
	response.Answer = append(response.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
		A:   net.IPv4(192, 0, 2, 1),
	})
	return makekey(query), response
}

// The cache holds whatever the VPN clients ask for, so it must not grow
// without end: a client querying random names would otherwise be able to use
// up the server's memory.
func TestCacheDropsTheLeastRecentlyUsedEntry(t *testing.T) {
	small, err := newResponseCache(2)
	if err != nil {
		t.Fatal(err)
	}
	proxy := &DNSProxy{cache: small}

	firstKey, first := responseWithTTL("first.example.com.", 300)
	secondKey, second := responseWithTTL("second.example.com.", 300)
	thirdKey, third := responseWithTTL("third.example.com.", 300)

	proxy.cacheResponse(firstKey, first)
	proxy.cacheResponse(secondKey, second)
	// touch the first entry so the second one is the least recently used
	proxy.cache.Get(firstKey)
	proxy.cacheResponse(thirdKey, third)

	if proxy.cache.Len() != 2 {
		t.Errorf("cache holds %d entries, want at most 2", proxy.cache.Len())
	}
	if _, found := proxy.cache.Get(secondKey); found {
		t.Error("the least recently used entry is still cached")
	}
	for _, key := range []string{firstKey, thirdKey} {
		if _, found := proxy.cache.Get(key); !found {
			t.Errorf("entry %q was dropped although it was used more recently", key)
		}
	}
}

// Nothing sweeps the cache in the background, so an entry that has expired
// must be recognised when it is looked up.
func TestLookupDoesNotServeAnExpiredEntry(t *testing.T) {
	proxy := newTestProxy(t) // no upstreams, so a cache miss cannot be answered
	key, response := responseWithTTL("expired.example.com.", 300)
	proxy.cache.put(key, response, time.Now().Add(-time.Second))

	query := new(dns.Msg)
	query.SetQuestion("expired.example.com.", dns.TypeA)
	if _, err := proxy.Lookup(query); err == nil {
		t.Fatal("the expired entry was served from the cache")
	}

	if _, found := proxy.cache.Get(key); found {
		t.Error("the expired entry is still in the cache")
	}
}

func TestLookupServesAnEntryThatIsStillValid(t *testing.T) {
	proxy := newTestProxy(t)
	key, response := responseWithTTL("valid.example.com.", 300)
	proxy.cache.put(key, response, time.Now().Add(time.Minute))

	query := new(dns.Msg)
	query.SetQuestion("valid.example.com.", dns.TypeA)
	got, err := proxy.Lookup(query)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Answer) != 1 {
		t.Fatalf("got %d answers, want 1", len(got.Answer))
	}
	if fmt.Sprint(got.Answer[0]) != fmt.Sprint(response.Answer[0]) {
		t.Errorf("got answer %v, want %v", got.Answer[0], response.Answer[0])
	}
	if _, found := proxy.cache.Get(key); !found {
		t.Error("a valid entry must stay in the cache")
	}
}

func TestNewHonoursTheConfiguredCacheSize(t *testing.T) {
	server, err := New(DNSServerOpts{Upstream: []string{"192.0.2.1"}, CacheSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	proxy := server.proxy

	if proxy.cache == nil {
		t.Fatal("caching is off although a cache size was configured")
	}
	for _, name := range []string{"a.example.com.", "b.example.com.", "c.example.com."} {
		key, response := responseWithTTL(name, 300)
		proxy.cacheResponse(key, response)
	}
	if proxy.cache.Len() != 2 {
		t.Errorf("cache holds %d entries, want the configured 2", proxy.cache.Len())
	}
}

// Size 0 turns caching off - every query then goes to the upstream, which is
// what an operator running their own resolver in front of us may want.
func TestNewWithoutCaching(t *testing.T) {
	server, err := New(DNSServerOpts{Upstream: []string{"192.0.2.1"}, CacheSize: 0})
	if err != nil {
		t.Fatal(err)
	}
	proxy := server.proxy

	if proxy.cache != nil {
		t.Fatal("expected no cache")
	}

	// neither storing nor looking up may touch the missing cache
	key, response := responseWithTTL("a.example.com.", 300)
	proxy.cacheResponse(key, response)

	query := new(dns.Msg)
	query.SetQuestion("a.example.com.", dns.TypeA)
	proxy.upstream = nil
	if _, err := proxy.Lookup(query); err == nil {
		t.Error("a lookup without upstreams and without a cache must fail")
	}
}

// largeResponse is what a resolver relays for a name with very many address
// records: close to the 64 KiB a response can have over TCP, and far more
// once parsed, as every record then carries the name as a string of its own.
func largeResponse(name string) (string, *dns.Msg) {
	key, response := responseWithTTL(name, 300)
	for i := 0; i < 3000; i++ {
		response.Answer = append(response.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.IPv4(10, byte(i>>16), byte(i>>8), byte(i)),
		})
	}
	return key, response
}

// The number of entries does not bound the memory: the clients decide what
// is asked, and one response can be 64 KiB. The cache therefore also counts
// bytes, and drops the least recently used entries when they are used up.
func TestCacheIsBoundedByBytes(t *testing.T) {
	cache := testCache(t)
	cache.maxBytes = 256 << 10
	proxy := &DNSProxy{cache: cache}

	label := strings.Repeat("a", 60)
	var keys []string
	for i := 0; i < 20; i++ {
		key, response := largeResponse(fmt.Sprintf("n%d.%s.%s.%s.example.com.", i, label, label, label))
		proxy.cacheResponse(key, response)
		keys = append(keys, key)
	}

	if cache.bytes > cache.maxBytes {
		t.Errorf("the cache counts %d bytes, over its bound of %d", cache.bytes, cache.maxBytes)
	}
	if cache.Len() == 0 || cache.Len() >= len(keys) {
		t.Errorf("the cache holds %d of %d large responses", cache.Len(), len(keys))
	}
	if _, found := cache.Get(keys[len(keys)-1]); !found {
		t.Error("the response stored last was dropped")
	}
	if _, found := cache.Get(keys[0]); found {
		t.Error("the response stored first is still there")
	}

	// what is counted is what is held: the wire form, in a buffer of its size
	held := 0
	for _, key := range cache.entries.Keys() {
		entry, _ := cache.entries.Peek(key)
		if cap(entry.wire) != len(entry.wire) {
			t.Fatalf("an entry of %d bytes holds a buffer of %d", len(entry.wire), cap(entry.wire))
		}
		if len(entry.wire) > dns.MaxMsgSize {
			t.Fatalf("an entry of %d bytes is no DNS message", len(entry.wire))
		}
		held += entry.size(key)
	}
	if held != cache.bytes {
		t.Errorf("the cache counts %d bytes and holds %d", cache.bytes, held)
	}
}

// Every way an entry leaves or is replaced keeps the count right - a count
// that drifts upwards would empty the cache over time, one that drifts
// downwards would stop bounding it.
func TestCacheCountsBytesThroughReplaceExpiryAndEviction(t *testing.T) {
	small, err := newResponseCache(2)
	if err != nil {
		t.Fatal(err)
	}
	proxy := &DNSProxy{cache: small}

	key, response := responseWithTTL("a.example.com.", 300)
	proxy.cacheResponse(key, response)
	once := small.bytes
	if once <= 0 {
		t.Fatalf("one entry counts %d bytes", once)
	}
	proxy.cacheResponse(key, response)
	if small.bytes != once {
		t.Errorf("storing the same entry again counts %d bytes, want %d", small.bytes, once)
	}

	// the limit on the number of entries pushes one out
	for _, name := range []string{"b.example.com.", "c.example.com."} {
		key, response := responseWithTTL(name, 300)
		proxy.cacheResponse(key, response)
	}
	if small.Len() != 2 || small.bytes != 2*once {
		t.Errorf("two entries of the same size count %d bytes, want %d", small.bytes, 2*once)
	}

	small.Remove(makekeyFor("b.example.com."))
	small.Remove(makekeyFor("c.example.com."))
	if small.Len() != 0 || small.bytes != 0 {
		t.Errorf("the empty cache holds %d entries and counts %d bytes", small.Len(), small.bytes)
	}
}

func makekeyFor(name string) string {
	key, _ := responseWithTTL(name, 300)
	return key
}

// A cached answer is handed out with what is left of its TTLs. With the
// original ones a client would keep a record for up to twice its lifetime.
func TestLookupCountsTheTTLDown(t *testing.T) {
	proxy := newTestProxy(t)
	key, response := responseWithTTL("aging.example.com.", 300)
	proxy.cacheResponse(key, response)

	// as if it had been stored 100 seconds ago
	entry, _ := proxy.cache.entries.Peek(key)
	entry.storedAt = entry.storedAt.Add(-100 * time.Second)
	proxy.cache.entries.Add(key, entry)

	query := new(dns.Msg)
	query.SetQuestion("aging.example.com.", dns.TypeA)
	got, err := proxy.Lookup(query)
	if err != nil {
		t.Fatal(err)
	}
	if ttl := got.Answer[0].Header().Ttl; ttl < 195 || ttl > 200 {
		t.Errorf("the cached record has a TTL of %d after 100 of 300 seconds, want 200", ttl)
	}
	if response.Answer[0].Header().Ttl != 300 {
		t.Error("caching changed the response it was given")
	}
}

// However long a record claims to live, the cache asks again after a day.
// And a TTL with the top bit set is no TTL at all (RFC 2181, section 8).
func TestCacheLimitsTheTTL(t *testing.T) {
	proxy := newTestProxy(t)

	key, response := responseWithTTL("forever.example.com.", math.MaxInt32)
	proxy.cacheResponse(key, response)
	entry, found := proxy.cache.Get(key)
	if !found {
		t.Fatal("a response with a long TTL was not cached")
	}
	if kept := time.Until(entry.expiresAt); kept > maxCacheTTL {
		t.Errorf("the response is kept for %v, want at most %v", kept, maxCacheTTL)
	}

	key, response = responseWithTTL("negative.example.com.", math.MaxUint32)
	proxy.cacheResponse(key, response)
	if _, found := proxy.cache.Get(key); found {
		t.Error("a response with a TTL above 2^31 was cached")
	}
}

// The upstream's OPT record belongs to one exchange with the upstream. It is
// not kept: its options are not for whoever is served from the cache next.
func TestCacheDoesNotKeepTheOPTRecord(t *testing.T) {
	proxy := newTestProxy(t)
	key, response := responseWithTTL("opt.example.com.", 300)
	response.SetEdns0(1232, false)
	response.IsEdns0().Option = append(response.IsEdns0().Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbb"})
	proxy.cacheResponse(key, response)

	if response.IsEdns0() == nil || response.Compress {
		t.Error("caching changed the response it was given")
	}
	entry, _ := proxy.cache.Get(key)
	cached, err := entry.message()
	if err != nil {
		t.Fatal(err)
	}
	if cached.IsEdns0() != nil {
		t.Error("the cached response has an OPT record")
	}
}
