package dnsproxy

import (
	"net/netip"
	"testing"

	"github.com/miekg/dns"
)

// The names under the VPN's domain are the devices and their owners. No
// query for one of them may reach the upstream resolver, whatever its type:
// a DS query used to, because it is the parent zone's to answer between name
// servers - and validating clients send one for every name they look up.
func TestQueriesForDeviceNamesStayOffTheUpstream(t *testing.T) {
	upstream := newRecordingUpstream(t, addressAnswer)
	server, err := New(DNSServerOpts{Upstream: []string{upstream.addr}, Domain: "vpn.example.test", CacheSize: DefaultCacheSize})
	if err != nil {
		t.Fatal(err)
	}
	server.PushAuthZone(Zone{{Owner: "alice", Name: "laptop"}: {netip.MustParseAddr("10.44.0.7")}})

	ask := func(name string, qtype uint16) *dns.Msg {
		query := new(dns.Msg)
		query.SetQuestion(name, qtype)
		recorder := &responseRecorder{}
		server.serveDNS(recorder, query)
		if recorder.msg == nil {
			t.Fatalf("no response for %s %s", name, dns.TypeToString[qtype])
		}
		return recorder.msg
	}

	if reply := ask("laptop.alice.vpn.example.test.", dns.TypeA); len(reply.Answer) != 1 {
		t.Fatalf("the device's address was not answered: %v", reply)
	}
	for _, name := range []string{"laptop.alice.vpn.example.test.", "Laptop.Alice.VPN.Example.Test.", "secret.bob.vpn.example.test.", "alice.vpn.example.test."} {
		for _, qtype := range []uint16{dns.TypeDS, dns.TypeAAAA, dns.TypeTXT, dns.TypeDNSKEY} {
			reply := ask(name, qtype)
			if !reply.Authoritative {
				t.Errorf("%s %s was not answered by the zone", name, dns.TypeToString[qtype])
			}
		}
	}
	if seen := upstream.seen(); len(seen) != 0 {
		t.Errorf("the upstream saw %d queries for names under the domain, the first for %s %s",
			len(seen), seen[0].Question[0].Name, dns.TypeToString[seen[0].Question[0].Qtype])
	}

	// what is not under the domain goes on, as does the DS record of the
	// domain itself: that one lives in the parent zone
	ask("www.example.test.", dns.TypeA)
	ask("notvpn.example.test.", dns.TypeDS)
	ask("vpn.example.test.", dns.TypeDS)
	if seen := upstream.seen(); len(seen) != 3 {
		t.Errorf("the upstream saw %d of the 3 queries that are its own", len(seen))
	}
}

// Without a domain there is no zone, and everything is the proxy's.
func TestWithoutADomainEverythingGoesToTheProxy(t *testing.T) {
	upstream := newRecordingUpstream(t, addressAnswer)
	server, err := New(DNSServerOpts{Upstream: []string{upstream.addr}})
	if err != nil {
		t.Fatal(err)
	}

	query := new(dns.Msg)
	query.SetQuestion("laptop.alice.vpn.example.test.", dns.TypeA)
	recorder := &responseRecorder{}
	server.serveDNS(recorder, query)
	if recorder.msg == nil || len(recorder.msg.Answer) != 1 || len(upstream.seen()) != 1 {
		t.Errorf("the query was not answered by the upstream: %v", recorder.msg)
	}
}
