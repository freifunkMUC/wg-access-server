package dnsproxy

import (
	"net/netip"
	"sync"
	"testing"

	"github.com/miekg/dns"
)

func TestDNSAuth_Lookup(t *testing.T) {
	serverAddr := netip.MustParseAddr("10.44.0.1")
	deviceAddr := netip.MustParseAddr("10.44.0.2")

	auth := &DNSAuth{
		Domain:   dns.Fqdn("vpn.example.com"),
		zoneLock: new(sync.RWMutex),
	}
	auth.PushZone(Zone{
		{}:                               {serverAddr},
		{Owner: "alice", Name: "laptop"}: {deviceAddr},
	})

	lookupA := func(t *testing.T, qname string) *dns.Msg {
		t.Helper()
		query := new(dns.Msg)
		query.SetQuestion(qname, dns.TypeA)
		resp, err := auth.Lookup(query)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	expectA := func(t *testing.T, resp *dns.Msg, addr netip.Addr) {
		t.Helper()
		if resp.Rcode != dns.RcodeSuccess {
			t.Fatalf("expected RcodeSuccess, got %s", dns.RcodeToString[resp.Rcode])
		}
		if len(resp.Answer) != 1 {
			t.Fatalf("expected 1 answer, got %d", len(resp.Answer))
		}
		a, ok := resp.Answer[0].(*dns.A)
		if !ok {
			t.Fatalf("expected A record, got %T", resp.Answer[0])
		}
		if a.A.String() != addr.String() {
			t.Fatalf("expected %s, got %s", addr, a.A)
		}
	}

	t.Run("device and owner names ignore case", func(t *testing.T) {
		auth.PushZone(Zone{
			{}:                               {serverAddr},
			{Owner: "alice", Name: "laptop"}: {deviceAddr},
			{Owner: "Bob", Name: "iPhone"}:   {deviceAddr},
		})
		for _, qname := range []string{"iphone.bob.vpn.example.com.", "IPHONE.BOB.vpn.example.com.", "iPhone.Bob.vpn.example.com."} {
			expectA(t, lookupA(t, qname), deviceAddr)
		}
	})

	t.Run("lowercase device query resolves", func(t *testing.T) {
		expectA(t, lookupA(t, "laptop.alice.vpn.example.com."), deviceAddr)
	})

	t.Run("mixed-case domain suffix resolves", func(t *testing.T) {
		expectA(t, lookupA(t, "laptop.alice.VpN.eXaMpLe.CoM."), deviceAddr)
	})

	t.Run("uppercase domain suffix resolves", func(t *testing.T) {
		expectA(t, lookupA(t, "laptop.alice.VPN.EXAMPLE.COM."), deviceAddr)
	})

	t.Run("mixed-case query for the search domain itself returns server address", func(t *testing.T) {
		expectA(t, lookupA(t, "VPN.Example.Com."), serverAddr)
	})

	t.Run("unknown device with mixed-case suffix returns NXDOMAIN", func(t *testing.T) {
		resp := lookupA(t, "unknown.alice.VPN.Example.COM.")
		if resp.Rcode != dns.RcodeNameError {
			t.Fatalf("expected NXDOMAIN, got %s", dns.RcodeToString[resp.Rcode])
		}
	})
}

// Two users whose names differ only in case would share one owner label.
// Which of their devices a name then led to was decided by the order of a
// map - so a user could get a name of another one to point at a device of
// their own. Neither of them is in the zone; everybody else is.
func TestPushZoneLeavesOutOwnersThatDifferOnlyInCase(t *testing.T) {
	auth := &DNSAuth{Domain: "vpn.example.test.", zoneLock: new(sync.RWMutex)}
	lookup := func(name string) *dns.Msg {
		query := new(dns.Msg)
		query.SetQuestion(name, dns.TypeA)
		reply, err := auth.Lookup(query)
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}

	for i := 0; i < 50; i++ {
		auth.PushZone(Zone{
			{Owner: "karl", Name: "nas"}:     {netip.MustParseAddr("10.44.0.2")},
			{Owner: "Karl", Name: "nas"}:     {netip.MustParseAddr("10.44.0.66")},
			{Owner: "Karl", Name: "printer"}: {netip.MustParseAddr("10.44.0.67")},
			{Owner: "alice", Name: "Laptop"}: {netip.MustParseAddr("10.44.0.7")},
			{Owner: "alice", Name: "phone"}:  {netip.MustParseAddr("10.44.0.8")},
		})
		for _, name := range []string{"nas.karl.vpn.example.test.", "nas.Karl.vpn.example.test.", "printer.karl.vpn.example.test."} {
			if reply := lookup(name); len(reply.Answer) != 0 || reply.Rcode != dns.RcodeNameError {
				t.Fatalf("%s is answered with %v although two users share the owner name", name, reply.Answer)
			}
		}
		if reply := lookup("laptop.alice.vpn.example.test."); len(reply.Answer) != 1 {
			t.Fatal("a user nobody shares a name with lost a device name")
		}
	}

	// once only one of them is left, the names are back
	auth.PushZone(Zone{{Owner: "Karl", Name: "nas"}: {netip.MustParseAddr("10.44.0.66")}})
	if reply := lookup("nas.karl.vpn.example.test."); len(reply.Answer) != 1 {
		t.Error("the remaining user's device has no name")
	}
}
