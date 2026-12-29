package dnsproxy

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// recordingUpstream is a resolver that keeps the queries it was sent and
// answers them with what answer makes of them.
type recordingUpstream struct {
	addr string

	mu      sync.Mutex
	queries []*dns.Msg
}

func newRecordingUpstream(t *testing.T, answer func(query *dns.Msg) *dns.Msg) *recordingUpstream {
	t.Helper()

	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := &recordingUpstream{addr: conn.LocalAddr().String()}
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		upstream.mu.Lock()
		upstream.queries = append(upstream.queries, r.Copy())
		upstream.mu.Unlock()
		_ = w.WriteMsg(answer(r))
	})}
	started := make(chan struct{})
	server.NotifyStartedFunc = func() { close(started) }
	go func() { _ = server.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = server.Shutdown() })
	return upstream
}

func (u *recordingUpstream) seen() []*dns.Msg {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]*dns.Msg{}, u.queries...)
}

// addressAnswer answers every query with one A record, signed when the query
// asks for DNSSEC records, and with a cookie as a resolver would add one.
func addressAnswer(query *dns.Msg) *dns.Msg {
	response := new(dns.Msg)
	response.SetReply(query)
	name := query.Question[0].Name
	response.Answer = append(response.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
		A:   net.IPv4(192, 0, 2, 1),
	})
	if opt := query.IsEdns0(); opt != nil {
		response.SetEdns0(1232, opt.Do())
		response.IsEdns0().Option = append(response.IsEdns0().Option,
			&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbb"})
		if opt.Do() {
			response.AuthenticatedData = true
			response.Answer = append(response.Answer, &dns.RRSIG{
				Hdr:         dns.RR_Header{Name: name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 300},
				TypeCovered: dns.TypeA, Algorithm: dns.ECDSAP256SHA256, Labels: 2, OrigTtl: 300,
				SignerName: "test.", Signature: "AAAA",
			})
		}
	}
	return response
}

// serve sends a client's query through the proxy as the listener would.
func serve(t *testing.T, proxy *DNSProxy, query *dns.Msg) *dns.Msg {
	t.Helper()
	recorder := &responseRecorder{}
	proxy.ServeDNS(recorder, query)
	if recorder.msg == nil {
		t.Fatal("no response written")
	}
	return recorder.msg
}

// The answer to a query is cached for every client, so the query the upstream
// sees must not carry anything one client chose beyond the question: not its
// id, not a client subnet or a cookie, not records in the other sections,
// and not "no recursion".
func TestUpstreamQueryTakesOnlyTheQuestionFromTheClient(t *testing.T) {
	upstream := newRecordingUpstream(t, addressAnswer)
	proxy := newTestProxy(t, upstream.addr)

	query := new(dns.Msg)
	query.SetQuestion("www.example.test.", dns.TypeA)
	query.Id = 4242
	query.RecursionDesired = false
	query.Answer = append(query.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: "other.example.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
		A:   net.IPv4(192, 0, 2, 99),
	})
	subnet := func() dns.EDNS0 {
		return &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IPv4(203, 0, 113, 0)}
	}
	query.SetEdns0(4096, false)
	query.IsEdns0().Option = append(query.IsEdns0().Option, subnet(), subnet(),
		&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "cccccccccccccccc"})

	reply := serve(t, proxy, query)
	if reply.Id != 4242 || reply.RecursionDesired || len(reply.Answer) != 1 {
		t.Errorf("the client's reply does not match its query: id %d, rd %v, %d answers", reply.Id, reply.RecursionDesired, len(reply.Answer))
	}

	seen := upstream.seen()
	if len(seen) != 1 {
		t.Fatalf("the upstream saw %d queries, want 1", len(seen))
	}
	sent := seen[0]
	if sent.Id == 4242 {
		t.Error("the upstream query carries the id the client chose")
	}
	if !sent.RecursionDesired {
		t.Error("the upstream query does not ask for recursion")
	}
	if len(sent.Question) != 1 || sent.Question[0] != query.Question[0] {
		t.Errorf("the upstream was asked %v, want the client's question", sent.Question)
	}
	if len(sent.Answer) != 0 || len(sent.Ns) != 0 {
		t.Error("records of the client's query were forwarded")
	}
	if len(sent.Extra) != 1 || sent.IsEdns0() == nil {
		t.Fatalf("the upstream query has %d additional records, want one OPT record", len(sent.Extra))
	}
	if opt := sent.IsEdns0(); len(opt.Option) != 0 || opt.UDPSize() != upstreamUDPSize || opt.Do() {
		t.Errorf("the upstream query's OPT record has %d options, size %d, DO %v", len(opt.Option), opt.UDPSize(), opt.Do())
	}
}

// A validating client sets DO, and often CD and AD. Those have to reach the
// upstream, and the signatures and the AD bit have to come back - from the
// upstream and from the cache alike. A client that did not ask gets neither,
// and no OPT record when it sent none.
func TestUpstreamQueryKeepsWhatAValidatingClientNeeds(t *testing.T) {
	upstream := newRecordingUpstream(t, addressAnswer)
	proxy := newTestProxy(t, upstream.addr)

	validating := func() *dns.Msg {
		query := new(dns.Msg)
		query.SetQuestion("signed.example.test.", dns.TypeA)
		query.CheckingDisabled = true
		query.AuthenticatedData = true
		query.SetEdns0(4096, true)
		return query
	}

	for _, source := range []string{"upstream", "cache"} {
		reply := serve(t, proxy, validating())
		if len(reply.Answer) != 2 || reply.Answer[1].Header().Rrtype != dns.TypeRRSIG {
			t.Fatalf("from the %s: the answer has no signature: %v", source, reply.Answer)
		}
		if !reply.AuthenticatedData || !reply.CheckingDisabled {
			t.Errorf("from the %s: AD %v, CD %v, want both", source, reply.AuthenticatedData, reply.CheckingDisabled)
		}
		opt := reply.IsEdns0()
		if opt == nil || !opt.Do() {
			t.Fatalf("from the %s: the reply has no OPT record with DO", source)
		}
		if len(opt.Option) != 0 {
			t.Errorf("from the %s: the reply carries the upstream's EDNS options: %v", source, opt.Option)
		}
	}

	seen := upstream.seen()
	if len(seen) != 1 {
		t.Fatalf("the upstream saw %d queries, want 1: the second is served from the cache", len(seen))
	}
	if sent := seen[0]; !sent.CheckingDisabled || !sent.AuthenticatedData || sent.IsEdns0() == nil || !sent.IsEdns0().Do() {
		t.Errorf("the upstream query lost CD, AD or DO: %v", sent)
	}

	plain := new(dns.Msg)
	plain.SetQuestion("signed.example.test.", dns.TypeA)
	reply := serve(t, proxy, plain)
	if len(reply.Answer) != 1 {
		t.Errorf("a client that did not ask for signatures got %d records", len(reply.Answer))
	}
	if reply.IsEdns0() != nil {
		t.Error("a client that sent no OPT record got one")
	}
	if seen := upstream.seen(); len(seen) != 2 || seen[1].IsEdns0().Do() {
		t.Error("the plain query was not sent on its own, without DO")
	}
}

// The DO bit counts in whichever OPT record it stands. Read from the last
// one only, a query with two would be sent without it and cached as if with.
func TestWantsDNSSECReadsEveryOPTRecord(t *testing.T) {
	query := new(dns.Msg)
	query.SetQuestion("example.test.", dns.TypeA)
	query.SetEdns0(1232, true)
	query.Extra = append(query.Extra, &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}})

	if !wantsDNSSEC(query) {
		t.Fatal("DO in the first of two OPT records was not seen")
	}
	if sent := upstreamQuery(query); !sent.IsEdns0().Do() {
		t.Error("the upstream query lost DO")
	}
}

// An answer about another name must not be handed out, and above all not be
// cached under the name that was asked. The id alone does not tell: it is
// all the client library compares.
func TestLookupRefusesAnAnswerToAnotherQuestion(t *testing.T) {
	upstream := newRecordingUpstream(t, func(query *dns.Msg) *dns.Msg {
		response := addressAnswer(query)
		response.Question[0].Name = "other.example.test."
		return response
	})
	proxy := newTestProxy(t, upstream.addr)

	query := new(dns.Msg)
	query.SetQuestion("www.example.test.", dns.TypeA)
	if response, err := proxy.Lookup(upstreamQuery(query)); err == nil {
		t.Fatalf("an answer to another question was accepted: %v", response.Answer)
	}
	if proxy.cache.Len() != 0 {
		t.Error("an answer to another question was cached")
	}
	if got := proxy.orderedUpstreams(); len(got) != 1 || len(proxy.failedAt) != 0 {
		t.Error("the upstream was marked as failing for an answer that may not be its own")
	}

	// 0x20: the case of the name does not make it another question
	mixed := newRecordingUpstream(t, func(query *dns.Msg) *dns.Msg {
		response := addressAnswer(query)
		response.Question[0].Name = "WWW.example.test."
		return response
	})
	proxy = newTestProxy(t, mixed.addr)
	if _, err := proxy.Lookup(upstreamQuery(query)); err != nil {
		t.Errorf("an answer that differs in case only was refused: %v", err)
	}
}

// What is not a name to resolve does not go to the upstream: a query in
// another class - CHAOS asks a resolver for its version and, with some, for
// its own upstreams -, a zone transfer, a query with two OPT records or an
// EDNS version the proxy does not speak. Each gets the response code that
// says so.
func TestQueriesTheProxyDoesNotSendOn(t *testing.T) {
	upstream := newRecordingUpstream(t, addressAnswer)
	proxy := newTestProxy(t, upstream.addr)

	chaos := new(dns.Msg)
	chaos.SetQuestion("version.bind.", dns.TypeTXT)
	chaos.Question[0].Qclass = dns.ClassCHAOS

	transfer := new(dns.Msg)
	transfer.SetQuestion("example.test.", dns.TypeAXFR)

	twoOPT := new(dns.Msg)
	twoOPT.SetQuestion("www.example.test.", dns.TypeA)
	twoOPT.SetEdns0(1232, false)
	twoOPT.Extra = append(twoOPT.Extra, &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}})

	version := new(dns.Msg)
	version.SetQuestion("www.example.test.", dns.TypeA)
	version.SetEdns0(1232, false)
	version.IsEdns0().SetVersion(1)

	for _, tt := range []struct {
		name  string
		query *dns.Msg
		rcode int
	}{
		{"CHAOS class", chaos, dns.RcodeRefused},
		{"zone transfer", transfer, dns.RcodeRefused},
		{"two OPT records", twoOPT, dns.RcodeFormatError},
		{"EDNS version 1", version, dns.RcodeBadVers},
	} {
		reply := serve(t, proxy, tt.query)
		if reply.Rcode != tt.rcode {
			t.Errorf("%s: answered with %s, want %s", tt.name, dns.RcodeToString[reply.Rcode], dns.RcodeToString[tt.rcode])
		}
		if reply.Id != tt.query.Id || !reply.Response {
			t.Errorf("%s: the reply does not match the query", tt.name)
		}
		// BADVERS is an extended code: it only fits with an OPT record
		if _, err := reply.Pack(); err != nil {
			t.Errorf("%s: the reply cannot be sent: %v", tt.name, err)
		}
	}
	if seen := upstream.seen(); len(seen) != 0 {
		t.Errorf("%d of these queries reached the upstream", len(seen))
	}
}

// A query is no answer, even with the right id and question.
func TestLookupRefusesAnAnswerThatIsNoResponse(t *testing.T) {
	upstream := newRecordingUpstream(t, func(query *dns.Msg) *dns.Msg {
		response := addressAnswer(query)
		response.Response = false
		return response
	})
	proxy := newTestProxy(t, upstream.addr)

	query := new(dns.Msg)
	query.SetQuestion("www.example.test.", dns.TypeA)
	if _, err := proxy.Lookup(upstreamQuery(query)); err == nil {
		t.Fatal("a message that is no response was accepted as the answer")
	}
}

// manyAddresses answers with count address records for the name.
func manyAddresses(count int) func(query *dns.Msg) *dns.Msg {
	return func(query *dns.Msg) *dns.Msg {
		response := new(dns.Msg)
		response.SetReply(query)
		response.Compress = true
		for i := 0; i < count; i++ {
			response.Answer = append(response.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   net.IPv4(192, 0, 2, byte(i)),
			})
		}
		return response
	}
}

// A reply goes out with its names compressed, as it came in. Uncompressed,
// every record repeats the name, and a reply that fitted into a packet at
// the resolver would be cut short on the way to the client.
func TestRepliesAreCompressed(t *testing.T) {
	upstream := newRecordingUpstream(t, manyAddresses(40))
	proxy := newTestProxy(t, upstream.addr)

	query := new(dns.Msg)
	query.SetQuestion("a-name-of-some-length.with-several-labels.example.test.", dns.TypeA)
	query.SetEdns0(4096, false)

	for _, source := range []string{"upstream", "cache"} {
		reply := serve(t, proxy, query)
		packed, err := reply.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if reply.Truncated || len(reply.Answer) != 40 {
			t.Errorf("from the %s: %d of 40 records, truncated %v", source, len(reply.Answer), reply.Truncated)
		}
		// 40 records of 16 bytes and the question; uncompressed about 2800
		if len(packed) > 800 {
			t.Errorf("from the %s: the reply takes %d bytes, it is not compressed", source, len(packed))
		}
	}
}

// Over UDP a reply is never larger than what the proxy itself offers, also
// for a client that offers more: the larger packet would be fragmented
// inside the tunnel. The client is told to ask again over TCP.
func TestUDPRepliesStayBelowTheSizeOfTheProxy(t *testing.T) {
	const name = "large.example.test."
	upstream := newTXTUpstream(t, map[string][]string{name: txtChunks(3000)})
	proxy := newTestProxy(t, upstream)
	proxy.udpClient.Timeout = 2 * time.Second
	proxy.tcpClient.Timeout = 2 * time.Second

	query := new(dns.Msg)
	query.SetQuestion(name, dns.TypeTXT)
	query.SetEdns0(4096, false)

	reply := serve(t, proxy, query)
	packed, err := reply.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if len(packed) > upstreamUDPSize || !reply.Truncated {
		t.Errorf("the reply over UDP takes %d bytes, truncated %v; want at most %d and truncated", len(packed), reply.Truncated, upstreamUDPSize)
	}

	recorder := &clientRecorder{addr: &net.TCPAddr{IP: net.ParseIP("10.44.0.2"), Port: 40000}}
	proxy.ServeDNS(recorder, query)
	if recorder.msg == nil || recorder.msg.Truncated || len(recorder.msg.Answer) != 1 {
		t.Errorf("over TCP the whole answer is expected: %v", recorder.msg)
	}
}
