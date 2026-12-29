package network

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func ruleset(t *testing.T, options ForwardingOptions) string {
	t.Helper()
	options, err := splitByFamily(options)
	require.NoError(t, err)
	rules, err := nftablesRuleset(options)
	require.NoError(t, err)
	return rules
}

// A tunnel smaller than the MTU the clients pick for themselves: the MSS they
// advertise is lowered to what fits it, before any rule that could accept the
// packet. Without it the answers come back in segments too large for the
// tunnel and are dropped after the encapsulation. The guard makes "lowered"
// explicit: only an MSS above the clamp is touched, so a client that already
// advertises less keeps its own value.
func TestNftablesRulesetClampsMSS(t *testing.T) {
	rules := ruleset(t, ForwardingOptions{
		CIDR:       "10.44.0.0/24",
		CIDRv6:     "fd48:4c4:7aa9::/64",
		NAT44:      true,
		NAT66:      true,
		AllowedIPs: []string{"0.0.0.0/0", "::/0"},
		MTU:        1250,
	})

	clamp := "tcp option maxseg size gt %d tcp option maxseg size set %d"
	assert.Contains(t, rules, "ip saddr 10.44.0.0/24 tcp flags & (syn|rst) == syn "+fmt.Sprintf(clamp, 1210, 1210))
	assert.Contains(t, rules, "ip6 saddr fd48:4c4:7aa9::/64 tcp flags & (syn|rst) == syn "+fmt.Sprintf(clamp, 1190, 1190))
	// No assignment without its guard: an unguarded "set" would be a plain overwrite.
	for _, rule := range strings.Split(rules, "\n") {
		if strings.Contains(rule, "maxseg size set") {
			assert.Contains(t, rule, "maxseg size gt", rule)
		}
	}
	// The clamp is the first rule of the chain: nothing accepts the packet before it.
	assert.Regexp(t, `policy accept;\n\t\tip saddr 10\.44\.0\.0/24 tcp flags & \(syn\|rst\) == syn tcp option maxseg size gt 1210`, rules)
}

// A network behind a device is that device's traffic, and its SYNs size its
// answers just the same: the clamp names it together with the VPN network, in
// one rule and before anything that could accept the packet.
func TestNftablesRulesetClampsRoutedNetworks(t *testing.T) {
	rules := ruleset(t, ForwardingOptions{
		CIDR:       "10.44.0.0/24",
		CIDRv6:     "fd48:4c4:7aa9::/64",
		AllowedIPs: []string{"0.0.0.0/0", "::/0"},
		Routed:     []string{"192.168.5.0/24", "2001:db8:5::/48"},
		MTU:        1250,
	})

	clamp := "tcp flags & (syn|rst) == syn tcp option maxseg size gt %d tcp option maxseg size set %d"
	assert.Contains(t, rules, "ip saddr { 10.44.0.0/24, 192.168.5.0/24 } "+fmt.Sprintf(clamp, 1210, 1210))
	assert.Contains(t, rules, "ip6 saddr { fd48:4c4:7aa9::/64, 2001:db8:5::/48 } "+fmt.Sprintf(clamp, 1190, 1190))

	// One clamp per family, and it comes first.
	assert.Equal(t, 2, strings.Count(rules, "maxseg size set"))
	assert.Regexp(t, `(?s)chain forward \{.*?policy accept;\s+ip saddr \{ 10\.44\.0\.0/24, 192\.168\.5\.0/24 \} tcp flags`, rules)
}

// The ruleset is one table, deleted and written again on every rebuild, so a
// rebuild accumulates nothing: the same options give the same ruleset, a new
// MTU replaces the old value, and an MTU that cannot be clamped leaves no rule
// behind - the nftables backend has no chain of its own to leak.
func TestNftablesRulesetIsReplacedNotAccumulated(t *testing.T) {
	options := ForwardingOptions{CIDR: "10.44.0.0/24", AllowedIPs: []string{"0.0.0.0/0"}, MTU: 1250}

	assert.Equal(t, ruleset(t, options), ruleset(t, options))
	assert.Contains(t, ruleset(t, options), "maxseg size set 1210")

	bigger := options
	bigger.MTU = 1420
	assert.Contains(t, ruleset(t, bigger), "maxseg size set 1380")
	assert.NotContains(t, ruleset(t, bigger), "maxseg size set 1210")

	// Unset, and too small for the smallest MSS a stack accepts.
	for _, mtu := range []int{0, 575} {
		disabled := options
		disabled.MTU = mtu
		assert.NotContains(t, ruleset(t, disabled), "maxseg", "an MTU of %d leaves nothing to clamp", mtu)
	}
}

// Without an MTU there is nothing to clamp to: the ruleset stays what it was.
func TestNftablesRulesetWithoutMTU(t *testing.T) {
	rules := ruleset(t, ForwardingOptions{CIDR: "10.44.0.0/24", AllowedIPs: []string{"0.0.0.0/0"}})

	assert.NotContains(t, rules, "maxseg")
}

// The defaults: dual stack, everything allowed, NAT for both families.
func TestNftablesRulesetDefaults(t *testing.T) {
	rules := ruleset(t, ForwardingOptions{
		GatewayIface: "eth0",
		CIDR:         "10.44.0.0/24",
		CIDRv6:       "fd48:4c4:7aa9::/64",
		NAT44:        true,
		NAT66:        true,
		AllowedIPs:   []string{"0.0.0.0/0", "::/0"},
	})

	assert.Equal(t, `table inet wg_access_server
delete table inet wg_access_server
table inet wg_access_server {
	chain forward {
		type filter hook forward priority filter; policy accept;
		ip saddr 10.44.0.0/24 ip daddr 0.0.0.0/0 accept
		ip saddr 10.44.0.0/24 reject
		ip6 saddr fd48:4c4:7aa9::/64 ip6 daddr ::/0 accept
		ip6 saddr fd48:4c4:7aa9::/64 reject
	}

	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr 10.44.0.0/24 oifname "eth0" masquerade
		ip6 saddr fd48:4c4:7aa9::/64 oifname "eth0" masquerade
	}
}
`, rules)
}

// Isolation first, then the allowed networks both ways because without NAT
// the answers are addressed to the clients, then the final reject.
func TestNftablesRulesetIsolatedWithoutNAT(t *testing.T) {
	rules := ruleset(t, ForwardingOptions{
		GatewayIface:    "eth0",
		CIDR:            "10.44.0.0/24",
		ClientIsolation: true,
		NAT44:           false,
		AllowedIPs:      []string{"192.168.1.0/24"},
	})

	assert.Contains(t, rules, `		ip saddr 10.44.0.0/24 ip daddr 10.44.0.0/24 reject
		ip saddr 10.44.0.0/24 ip daddr 192.168.1.0/24 accept
		ip saddr 192.168.1.0/24 ip daddr 10.44.0.0/24 ct state established,related accept
		ip saddr 10.44.0.0/24 reject
`)
	assert.NotContains(t, rules, "masquerade")
	assert.NotContains(t, rules, "ip6")
}

// Traffic from a network behind a device is that device's traffic: it goes
// through isolation, the allowed networks and the final reject like the VPN
// network does. Only answers to a client that reached into the network come
// back regardless, and every client may still reach it.
func TestNftablesRulesetRoutedNetworks(t *testing.T) {
	rules := ruleset(t, ForwardingOptions{
		GatewayIface:    "eth0",
		CIDR:            "10.44.0.0/24",
		CIDRv6:          "fd48:4c4:7aa9::/64",
		ClientIsolation: true,
		NAT44:           false,
		NAT66:           true,
		AllowedIPs:      []string{"192.168.1.0/24", "2001:db8::/32"},
		Routed:          []string{"192.168.5.0/24", "192.168.6.0/24", "2001:db8:5::/48"},
	})

	assert.Contains(t, rules, `		ip saddr { 192.168.5.0/24, 192.168.6.0/24 } ct state established,related accept
		ip saddr { 10.44.0.0/24, 192.168.5.0/24, 192.168.6.0/24 } ip daddr 10.44.0.0/24 reject
		ip saddr { 10.44.0.0/24, 192.168.5.0/24, 192.168.6.0/24 } ip daddr 192.168.1.0/24 accept
		ip saddr { 10.44.0.0/24, 192.168.5.0/24, 192.168.6.0/24 } ip daddr 192.168.5.0/24 accept
		ip saddr { 10.44.0.0/24, 192.168.5.0/24, 192.168.6.0/24 } ip daddr 192.168.6.0/24 accept
		ip saddr 192.168.1.0/24 ip daddr { 10.44.0.0/24, 192.168.5.0/24, 192.168.6.0/24 } ct state established,related accept
		ip saddr { 10.44.0.0/24, 192.168.5.0/24, 192.168.6.0/24 } reject
		ip6 saddr 2001:db8:5::/48 ct state established,related accept
		ip6 saddr { fd48:4c4:7aa9::/64, 2001:db8:5::/48 } ip6 daddr fd48:4c4:7aa9::/64 reject
		ip6 saddr { fd48:4c4:7aa9::/64, 2001:db8:5::/48 } ip6 daddr 2001:db8::/32 accept
		ip6 saddr { fd48:4c4:7aa9::/64, 2001:db8:5::/48 } ip6 daddr 2001:db8:5::/48 accept
		ip6 saddr { fd48:4c4:7aa9::/64, 2001:db8:5::/48 } reject
`)
	// no accept from a routed network to the clients but the answers
	assert.NotContains(t, rules, "ip saddr 192.168.5.0/24 ip daddr 10.44.0.0/24 accept")
	// the masquerading stays with the VPN network
	assert.Contains(t, rules, `ip6 saddr fd48:4c4:7aa9::/64 oifname "eth0" masquerade`)
}

// The networks behind a policy member's device are in the policy's set, so the
// policy restricts what comes from them, as it does for the device itself.
func TestNftablesRulesetPolicyMemberWithRoutedNetwork(t *testing.T) {
	rules := ruleset(t, ForwardingOptions{
		CIDR:       "10.44.0.0/24",
		NAT44:      true,
		AllowedIPs: []string{"0.0.0.0/0"},
		Routed:     []string{"192.168.5.0/24"},
		Policies: []Policy{
			{Name: "staff", AllowedIPs: []string{"10.0.5.0/24"}, Members: []string{"10.44.0.2/32", "192.168.5.0/24"}},
		},
	})

	assert.Contains(t, rules, "elements = { 10.44.0.2, 192.168.5.0/24 }")
	assert.Contains(t, rules, `		ip saddr 192.168.5.0/24 ct state established,related accept
		ip saddr @policy_staff_ip ip daddr 10.0.5.0/24 accept
		ip saddr @members_ip reject
		ip saddr { 10.44.0.0/24, 192.168.5.0/24 } ip daddr 0.0.0.0/0 accept
`)
}

func TestNftablesRulesetIPv6Only(t *testing.T) {
	rules := ruleset(t, ForwardingOptions{
		GatewayIface: "eth0",
		CIDRv6:       "fd48:4c4:7aa9::/64",
		NAT66:        true,
		AllowedIPs:   []string{"0.0.0.0/0", "::/0"},
	})

	assert.NotContains(t, rules, "ip saddr")
	assert.Contains(t, rules, `ip6 saddr fd48:4c4:7aa9::/64 oifname "eth0" masquerade`)
}

// An IPv4-mapped address in allowedIPs is an IPv4 network, as with iptables.
func TestNftablesRulesetMappedAddress(t *testing.T) {
	rules := ruleset(t, ForwardingOptions{
		CIDR:       "10.44.0.0/24",
		NAT44:      true,
		AllowedIPs: []string{"::ffff:192.168.1.0/120"},
	})

	assert.Contains(t, rules, "ip saddr 10.44.0.0/24 ip daddr 192.168.1.0/24 accept")
}

func TestNftablesRulesetNormalizesTheVPNNetwork(t *testing.T) {
	rules := ruleset(t, ForwardingOptions{CIDR: "10.44.0.1/24", AllowedIPs: []string{"0.0.0.0/0"}})

	assert.Contains(t, rules, "ip saddr 10.44.0.0/24 reject")
}

// The interface name ends up inside the ruleset. It must not be able to
// close the string and add rules of its own.
func TestNftablesRulesetRejectsBadInterfaceNames(t *testing.T) {
	for _, name := range []string{`eth0" accept; #`, "eth0 eth1", "an-interface-name-too-long", "eth0\n"} {
		options, err := splitByFamily(ForwardingOptions{GatewayIface: name, CIDR: "10.44.0.0/24", NAT44: true})
		require.NoError(t, err)
		_, err = nftablesRuleset(options)
		assert.Error(t, err, "%q", name)
	}
}

func TestResolveFirewall(t *testing.T) {
	for _, tc := range []struct {
		firewall string
		disable  bool
		want     string
		fails    bool
	}{
		{"", false, FirewallIPTables, false},
		{"", true, FirewallNone, false},
		{"nftables", false, FirewallNftables, false},
		{"none", true, FirewallNone, false},
		{"nftables", true, "", true},
		{"nftabels", false, "", true},
	} {
		got, err := ResolveFirewall(tc.firewall, tc.disable)
		if tc.fails {
			assert.Error(t, err, "%+v", tc)
			continue
		}
		require.NoError(t, err, "%+v", tc)
		assert.Equal(t, tc.want, got, "%+v", tc)
	}
}

// Applies the ruleset to a kernel - in a network namespace of its own, which
// needs neither root nor touches the machine's firewall. Twice, because the
// second start must replace what the first one left.
//
// The CI sets WG_TEST_NFTABLES, so that a runner without nft or user
// namespaces fails the test instead of skipping it unnoticed.
func TestNftablesRulesetApplies(t *testing.T) {
	skip := t.Skipf
	if os.Getenv("WG_TEST_NFTABLES") != "" {
		skip = t.Fatalf
	}
	if _, err := exec.LookPath("nft"); err != nil {
		skip("nft is not installed")
	}
	if err := exec.Command("unshare", "--net", "--map-root-user", "true").Run(); err != nil {
		skip("cannot create a network namespace: %v", err)
	}

	first := ruleset(t, ForwardingOptions{
		GatewayIface: "eth0", CIDR: "10.44.0.0/24", CIDRv6: "fd48:4c4:7aa9::/64",
		NAT44: true, NAT66: true, ClientIsolation: true,
		AllowedIPs: []string{"0.0.0.0/0", "::/0"},
	})
	second := ruleset(t, ForwardingOptions{
		GatewayIface: "eth1", CIDR: "10.55.0.0/24",
		AllowedIPs: []string{"192.168.1.0/24"},
	})
	// the policies have to load as well: sets, the rules naming them, and an
	// empty set for a policy nobody is in
	third := ruleset(t, ForwardingOptions{
		GatewayIface: "eth1", CIDR: "10.66.0.0/24", CIDRv6: "fd48:4c4:7aa9::/64",
		NAT44: true, NAT66: true,
		AllowedIPs:      []string{"0.0.0.0/0", "::/0"},
		ServerAddresses: []string{"10.66.0.1", "fd48:4c4:7aa9::1"},
		Policies: []Policy{
			{
				Name:       "contractors",
				AllowedIPs: []string{"10.0.5.0/24", "2001:db8:5::/48"},
				Members:    []string{"10.66.0.2/32", "fd48:4c4:7aa9::2/128"},
			},
			{Name: "guests", AllowedIPs: []string{"192.168.9.0/24"}},
		},
	})
	// networks behind devices: anonymous sets, conntrack, networks in a
	// policy's set, and two members' entries that overlap
	fourth := ruleset(t, ForwardingOptions{
		GatewayIface: "eth1", CIDR: "10.77.0.0/24", CIDRv6: "fd48:4c4:7aa9::/64",
		ClientIsolation: true,
		AllowedIPs:      []string{"192.168.1.0/24", "2001:db8::/32"},
		Routed:          []string{"192.168.5.0/24", "192.168.7.0/24", "2001:db8:5::/48"},
		Policies: []Policy{
			{
				Name:       "staff",
				AllowedIPs: []string{"10.0.5.0/24"},
				Members:    []string{"10.77.0.2/32", "192.168.5.0/24", "192.168.5.7/32", "2001:db8:5::/48"},
			},
		},
	})
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "fourth.nft"), []byte(fourth), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "first.nft"), []byte(first), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "second.nft"), []byte(second), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "third.nft"), []byte(third), 0o600))

	out, err := exec.Command("unshare", "--net", "--map-root-user", "sh", "-c",
		`nft -f "$1/first.nft" && nft -f "$1/first.nft" && nft -f "$1/second.nft" && nft list ruleset`,
		"sh", dir).CombinedOutput()
	require.NoError(t, err, string(out))

	listed := string(out)
	assert.Equal(t, 1, strings.Count(listed, "table inet wg_access_server"), listed)
	assert.Contains(t, listed, "ip saddr 10.55.0.0/24 ip daddr 192.168.1.0/24 accept")
	assert.Contains(t, listed, "ip saddr 192.168.1.0/24 ip daddr 10.55.0.0/24 ct state established,related accept")
	assert.Contains(t, listed, "reject with icmp port-unreachable")
	assert.NotContains(t, listed, "10.44.0.0", "the first start's rules are still there")
	assert.NotContains(t, listed, "xt ", "native rules only, no iptables compatibility")

	out, err = exec.Command("unshare", "--net", "--map-root-user", "sh", "-c",
		`nft -f "$1/third.nft" && nft list ruleset`, "sh", dir).CombinedOutput()
	require.NoError(t, err, string(out))

	listed = string(out)
	assert.Contains(t, listed, "elements = { 10.66.0.2 }")
	assert.Contains(t, listed, "ip saddr @policy_contractors_ip ip daddr 10.0.5.0/24 accept")
	assert.Contains(t, listed, "ip6 saddr @policy_contractors_ip6 ip6 daddr 2001:db8:5::/48 accept")
	assert.Contains(t, listed, "ip saddr @members_ip reject")
	assert.Contains(t, listed, "set policy_guests_ip", "a policy nobody is in still has its set")

	out, err = exec.Command("unshare", "--net", "--map-root-user", "sh", "-c",
		`nft -f "$1/fourth.nft" && nft list ruleset`, "sh", dir).CombinedOutput()
	require.NoError(t, err, string(out))

	listed = string(out)
	// nft lists the members of an anonymous set sorted
	assert.Contains(t, listed, "ip saddr { 192.168.5.0/24, 192.168.7.0/24 } ct state established,related accept")
	assert.Contains(t, listed, "ip saddr { 10.77.0.0/24, 192.168.5.0/24, 192.168.7.0/24 } ip daddr 10.77.0.0/24 reject")
	assert.Contains(t, listed, "ip6 saddr { 2001:db8:5::/48, fd48:4c4:7aa9::/64 } reject")
	assert.Contains(t, listed, "elements = { 10.77.0.2, 192.168.5.0/24 }", "the overlapping member is merged")
	assert.Contains(t, listed, "elements = { 2001:db8:5::/48 }")
}

// A policy restricts its members to its own networks: their devices are in a
// set, the set gets the policy's networks, and it is rejected before the rules
// that say what everybody else may reach.
func TestNftablesRulesetPolicies(t *testing.T) {
	rules := ruleset(t, ForwardingOptions{
		GatewayIface:    "eth0",
		CIDR:            "10.44.0.0/24",
		NAT44:           true,
		AllowedIPs:      []string{"0.0.0.0/0"},
		ServerAddresses: []string{"10.44.0.1"},
		Policies: []Policy{
			{Name: "contractors", AllowedIPs: []string{"10.0.5.0/24"}, Members: []string{"10.44.0.2/32", "10.44.0.3/32"}},
			// nobody is in this one, and it still has to load
			{Name: "guests", AllowedIPs: []string{"192.168.9.0/24"}},
		},
	})

	assert.Equal(t, `table inet wg_access_server
delete table inet wg_access_server
table inet wg_access_server {
	set policy_contractors_ip {
		type ipv4_addr
		flags interval
		auto-merge
		elements = { 10.44.0.2, 10.44.0.3 }
	}

	set policy_guests_ip {
		type ipv4_addr
		flags interval
		auto-merge
	}

	set members_ip {
		type ipv4_addr
		flags interval
		auto-merge
		elements = { 10.44.0.2, 10.44.0.3 }
	}

	chain forward {
		type filter hook forward priority filter; policy accept;
		ip saddr 10.44.0.0/24 ip daddr 10.44.0.1 accept
		ip saddr @policy_contractors_ip ip daddr 10.0.5.0/24 accept
		ip saddr @policy_guests_ip ip daddr 192.168.9.0/24 accept
		ip saddr @members_ip reject
		ip saddr 10.44.0.0/24 ip daddr 0.0.0.0/0 accept
		ip saddr 10.44.0.0/24 reject
	}

	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr 10.44.0.0/24 oifname "eth0" masquerade
	}
}
`, rules)
}

// Without NAT the answers come back to the clients' own addresses, so a
// policy's networks have to reach its members as well - with answers only. A
// rule without the connection state would let every client whose address
// lies in such a network open connections to the members.
func TestNftablesRulesetPoliciesWithoutNAT(t *testing.T) {
	rules := ruleset(t, ForwardingOptions{
		CIDR:       "10.44.0.0/24",
		AllowedIPs: []string{"10.1.0.0/16"},
		Policies: []Policy{
			{Name: "staff", AllowedIPs: []string{"10.0.5.0/24"}, Members: []string{"10.44.0.2/32"}},
		},
	})

	assert.Contains(t, rules, "ip saddr @policy_staff_ip ip daddr 10.0.5.0/24 accept")
	assert.Contains(t, rules, "ip saddr 10.0.5.0/24 ip daddr @policy_staff_ip ct state established,related accept")
	assert.Contains(t, rules, "ip saddr 10.1.0.0/16 ip daddr 10.44.0.0/24 ct state established,related accept")
	assert.NotContains(t, rules, "ip daddr @policy_staff_ip accept")
	assert.NotContains(t, rules, "ip daddr 10.44.0.0/24 accept")
}

// Each family sees only what belongs to it. A policy that names no networks
// of a family still restricts its members there: they reach the server and
// nothing else.
func TestNftablesRulesetPoliciesPerFamily(t *testing.T) {
	rules := ruleset(t, ForwardingOptions{
		CIDR:       "10.44.0.0/24",
		CIDRv6:     "fd48:4c4:7aa9::/64",
		NAT44:      true,
		NAT66:      true,
		AllowedIPs: []string{"0.0.0.0/0", "::/0"},
		Policies: []Policy{{
			Name:       "staff",
			AllowedIPs: []string{"10.0.5.0/24", "2001:db8:5::/48"},
			Members:    []string{"10.44.0.2/32", "fd48:4c4:7aa9::2/128"},
		}, {
			Name:       "v4only",
			AllowedIPs: []string{"192.168.9.0/24"},
			Members:    []string{"10.44.0.3/32", "fd48:4c4:7aa9::3/128"},
		}},
	})

	assert.Contains(t, rules, "elements = { 10.44.0.2 }")
	assert.Contains(t, rules, "elements = { fd48:4c4:7aa9::2 }")
	assert.Contains(t, rules, "ip6 saddr @policy_staff_ip6 ip6 daddr 2001:db8:5::/48 accept")
	assert.Contains(t, rules, "ip saddr @policy_v4only_ip ip daddr 192.168.9.0/24 accept")
	assert.NotContains(t, rules, "ip6 saddr @policy_v4only_ip6 ip6 daddr", "a policy without IPv6 networks opens none")
	assert.Contains(t, rules, "elements = { fd48:4c4:7aa9::2, fd48:4c4:7aa9::3 }", "the IPv6 address of a v4only device is not restricted")
}

// A policy with IPv4 networks only, on a server that has IPv6 too, must not
// leave its members everything vpn.allowedIPs opens over IPv6: the policy is
// what they may reach, and over IPv6 that is nothing but the server.
func TestNftablesRulesetPolicyWithoutNetworksOfAFamily(t *testing.T) {
	rules := ruleset(t, ForwardingOptions{
		CIDR:            "10.44.0.0/24",
		CIDRv6:          "fd48:4c4:7aa9::/64",
		NAT44:           true,
		NAT66:           true,
		AllowedIPs:      []string{"0.0.0.0/0", "::/0"},
		ServerAddresses: []string{"10.44.0.1", "fd48:4c4:7aa9::1"},
		Policies: []Policy{{
			Name:       "staff",
			AllowedIPs: []string{"10.0.5.0/24"},
			Members:    []string{"10.44.0.2/32", "fd48:4c4:7aa9::2/128"},
		}},
	})

	forward := rules[strings.Index(rules, "chain forward"):]
	lines := strings.Split(forward, "\n")
	at := func(rule string) int {
		t.Helper()
		for i, line := range lines {
			if strings.TrimSpace(line) == rule {
				return i
			}
		}
		t.Fatalf("no rule %q in\n%s", rule, rules)
		return -1
	}

	server := at("ip6 saddr fd48:4c4:7aa9::/64 ip6 daddr fd48:4c4:7aa9::1 accept")
	reject := at("ip6 saddr @members_ip6 reject")
	everything := at("ip6 saddr fd48:4c4:7aa9::/64 ip6 daddr ::/0 accept")
	assert.Less(t, server, reject, "the server is reachable before the members are turned away")
	assert.Less(t, reject, everything, "the members are turned away before what everybody may reach")
	assert.Contains(t, rules, "elements = { fd48:4c4:7aa9::2 }")
	assert.NotContains(t, rules, "ip6 saddr @policy_staff_ip6 ip6 daddr", "the policy opens nothing over IPv6")
}

// Nothing but a name the configuration was checked for may end up in a set
// name.
func TestNftablesRulesetRejectsBadPolicyNames(t *testing.T) {
	for _, name := range []string{"has space", "semi;colon", "", strings.Repeat("a", 33), "with-dash"} {
		_, err := nftablesRuleset(ForwardingOptions{
			CIDR:     "10.44.0.0/24",
			Policies: []Policy{{Name: name, AllowedIPs: []string{"10.0.5.0/24"}}},
		})
		assert.Error(t, err, "policy name %q was accepted", name)
	}
}

// Every set gets a name of its own, whatever the policies are called. nft
// merges two declarations of the same set: a policy called "members" used to
// share its set with the one of everybody in any policy, and every member of
// any policy reached its networks.
func TestNftablesRulesetSetNamesAreUnique(t *testing.T) {
	rules := ruleset(t, ForwardingOptions{
		CIDR:   "10.44.0.0/24",
		CIDRv6: "fd48:4c4:7aa9::/64",
		NAT44:  true,
		NAT66:  true,
		Policies: []Policy{
			{Name: "members", AllowedIPs: []string{"10.0.5.0/24", "2001:db8::/32"}, Members: []string{"10.44.0.2/32"}},
			{Name: "staff", AllowedIPs: []string{"10.0.6.0/24"}, Members: []string{"10.44.0.3/32"}},
		},
	})

	seen := map[string]bool{}
	for _, line := range strings.Split(rules, "\n") {
		name, ok := strings.CutPrefix(strings.TrimSpace(line), "set ")
		if !ok {
			continue
		}
		name = strings.TrimSuffix(name, " {")
		assert.False(t, seen[name], "set %s is declared twice", name)
		seen[name] = true
	}
	assert.Len(t, seen, 6) // members, staff and everybody in a policy, per family
}
