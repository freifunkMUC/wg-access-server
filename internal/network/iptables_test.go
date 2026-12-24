package network

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// inNetns marks the run that happens inside the network namespace.
const inNetns = "WG_TEST_IN_NETNS"

// netnsTest runs the test again in a network namespace of its own, where it
// can set up firewall rules without root and without touching the machine. A
// mount namespace of its own lets it add network namespaces with "ip netns".
//
// It returns true in the inner run, where the body belongs. The CI sets
// WG_TEST_NFTABLES, so that a runner without the tools fails the test instead
// of skipping it unnoticed.
func netnsTest(t *testing.T, tools ...string) bool {
	t.Helper()
	if os.Getenv(inNetns) != "" {
		return true
	}

	skip := t.Skipf
	if os.Getenv("WG_TEST_NFTABLES") != "" {
		skip = t.Fatalf
	}
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			skip("%s is not installed", tool)
		}
	}
	if err := exec.Command("unshare", "--net", "--mount", "--map-root-user", "true").Run(); err != nil {
		skip("cannot create a network namespace: %v", err)
	}

	inner := exec.Command("unshare", "--net", "--mount", "--map-root-user",
		os.Args[0], "-test.run", "^"+t.Name()+"$", "-test.v")
	inner.Env = append(os.Environ(), inNetns+"=1")
	out, err := inner.CombinedOutput()
	require.NoError(t, err, string(out))
	t.Log(string(out))
	return false
}

// The rules the iptables backend sets up, in the order it sets them up: an
// accept for an allowed network only counts before the reject that follows.
// What the clients send goes to a chain of its own, which ends in a reject.
func TestIPTablesRules(t *testing.T) {
	if !netnsTest(t, "iptables", "ip6tables") {
		return
	}

	err := ConfigureForwarding(ForwardingOptions{
		Firewall:        FirewallIPTables,
		GatewayIface:    "eth0",
		CIDR:            "10.44.0.0/24",
		CIDRv6:          "fd48:4c4:7aa9::/64",
		NAT44:           true,
		NAT66:           false,
		ClientIsolation: true,
		AllowedIPs:      []string{"192.168.1.0/24", "2001:db8::/32"},
	})
	require.NoError(t, err)

	assert.Equal(t, []string{
		"-A FORWARD -j WG_ACCESS_SERVER_FORWARD",
		"-A WG_ACCESS_SERVER_CLIENTS -d 10.44.0.0/24 -j REJECT --reject-with icmp-port-unreachable",
		"-A WG_ACCESS_SERVER_CLIENTS -d 192.168.1.0/24 -j ACCEPT",
		"-A WG_ACCESS_SERVER_CLIENTS -j REJECT --reject-with icmp-port-unreachable",
		"-A WG_ACCESS_SERVER_FORWARD -s 10.44.0.0/24 -j WG_ACCESS_SERVER_CLIENTS",
	}, rules(t, "iptables-save", "filter"))

	assert.Equal(t, []string{
		"-A POSTROUTING -j WG_ACCESS_SERVER_POSTROUTING",
		"-A WG_ACCESS_SERVER_POSTROUTING -s 10.44.0.0/24 -o eth0 -j MASQUERADE",
	}, rules(t, "iptables-save", "nat"))

	// without NAT the answers come back to the clients' own addresses
	assert.Equal(t, []string{
		"-A FORWARD -j WG_ACCESS_SERVER_FORWARD",
		"-A WG_ACCESS_SERVER_CLIENTS -d fd48:4c4:7aa9::/64 -j REJECT --reject-with icmp6-port-unreachable",
		"-A WG_ACCESS_SERVER_CLIENTS -d 2001:db8::/32 -j ACCEPT",
		"-A WG_ACCESS_SERVER_CLIENTS -j REJECT --reject-with icmp6-port-unreachable",
		"-A WG_ACCESS_SERVER_FORWARD -s fd48:4c4:7aa9::/64 -j WG_ACCESS_SERVER_CLIENTS",
		"-A WG_ACCESS_SERVER_FORWARD -s 2001:db8::/32 -d fd48:4c4:7aa9::/64 -j ACCEPT",
	}, rules(t, "ip6tables-save", "filter"))

	// NAT66 is off, so nothing is masqueraded
	assert.Equal(t, []string{"-A POSTROUTING -j WG_ACCESS_SERVER_POSTROUTING"}, rules(t, "ip6tables-save", "nat"))
}

// The MSS the clients advertise is clamped to what the tunnel carries, in a
// table of its own at the mangle hook: the filter chain's accepts would keep
// the rule from ever seeing the packet, and the answers would come back in
// segments too large to survive the encapsulation.
func TestIPTablesClampsMSS(t *testing.T) {
	if !netnsTest(t, "iptables", "ip6tables") {
		return
	}

	err := ConfigureForwarding(ForwardingOptions{
		Firewall:   FirewallIPTables,
		CIDR:       "10.44.0.0/24",
		CIDRv6:     "fd48:4c4:7aa9::/64",
		NAT44:      true,
		AllowedIPs: []string{"0.0.0.0/0"},
		MTU:        1250,
	})
	require.NoError(t, err)

	assert.Equal(t, []string{
		"-A FORWARD -j WG_ACCESS_SERVER_MSS",
		"-A WG_ACCESS_SERVER_MSS -s 10.44.0.0/24 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1210",
	}, rules(t, "iptables-save", "mangle"))

	// IPv6 headers are twenty bytes longer, so its MSS is that much smaller.
	assert.Equal(t, []string{
		"-A FORWARD -j WG_ACCESS_SERVER_MSS",
		"-A WG_ACCESS_SERVER_MSS -s fd48:4c4:7aa9::/64 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1190",
	}, rules(t, "ip6tables-save", "mangle"))
}

// Without an MTU nothing is clamped: the tunnel is the operator's business
// then, and a wrong guess would only make the segments smaller than they have
// to be.
func TestIPTablesWithoutMTUDoesNotClamp(t *testing.T) {
	if !netnsTest(t, "iptables", "ip6tables") {
		return
	}

	err := ConfigureForwarding(ForwardingOptions{
		Firewall: FirewallIPTables, CIDR: "10.44.0.0/24", AllowedIPs: []string{"0.0.0.0/0"},
	})
	require.NoError(t, err)

	assert.Empty(t, rules(t, "iptables-save", "mangle"))
}

// The clamp is set up again whenever a routed network or a policy member
// changes. A second rebuild must replace it, not add a second copy: two rules
// would keep working, but the table would grow on every change.
func TestIPTablesClampIsRebuiltInPlace(t *testing.T) {
	if !netnsTest(t, "iptables", "ip6tables") {
		return
	}

	options := ForwardingOptions{
		Firewall: FirewallIPTables, CIDR: "10.44.0.0/24", AllowedIPs: []string{"0.0.0.0/0"}, MTU: 1250,
	}
	for range 3 {
		require.NoError(t, ConfigureForwarding(options))
	}

	assert.Equal(t, []string{
		"-A FORWARD -j WG_ACCESS_SERVER_MSS",
		"-A WG_ACCESS_SERVER_MSS -s 10.44.0.0/24 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1210",
	}, rules(t, "iptables-save", "mangle"))

	// A changed MTU takes effect on the next rebuild, and the old value is
	// gone rather than left next to it.
	options.MTU = 1420
	require.NoError(t, ConfigureForwarding(options))
	assert.Equal(t, []string{
		"-A FORWARD -j WG_ACCESS_SERVER_MSS",
		"-A WG_ACCESS_SERVER_MSS -s 10.44.0.0/24 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1380",
	}, rules(t, "iptables-save", "mangle"))
}

// The clamp does not outlive the configuration that asked for it: a rebuild
// with the MTU unset, or with one too small for the smallest MSS a stack
// accepts, has to take the chain and its jump away. Leaving them would keep
// rewriting the MSS of clients the configuration no longer describes, and the
// warning at startup would be the only trace of it.
func TestIPTablesClampIsDroppedWhenNothingIsClamped(t *testing.T) {
	if !netnsTest(t, "iptables", "ip6tables") {
		return
	}

	for _, mtu := range []int{0, 575} {
		options := ForwardingOptions{
			Firewall: FirewallIPTables, CIDR: "10.44.0.0/24", AllowedIPs: []string{"0.0.0.0/0"}, MTU: 1250,
		}
		require.NoError(t, ConfigureForwarding(options))
		require.NotEmpty(t, rules(t, "iptables-save", "mangle"))

		options.MTU = mtu
		require.NoError(t, ConfigureForwarding(options))
		assert.Empty(t, rules(t, "iptables-save", "mangle"), "an MTU of %d leaves nothing to clamp", mtu)
	}
}

// A network behind a device is that device's traffic, and its SYNs size its
// answers just the same: the clamp has to cover it, or a client routing a LAN
// through the tunnel would get oversized answers for everything on that LAN.
func TestIPTablesClampCoversRoutedNetworks(t *testing.T) {
	if !netnsTest(t, "iptables", "ip6tables") {
		return
	}

	require.NoError(t, ConfigureForwarding(ForwardingOptions{
		Firewall: FirewallIPTables,
		CIDR:     "10.44.0.0/24",
		CIDRv6:   "fd48:4c4:7aa9::/64",
		Routed:   []string{"192.168.5.0/24", "2001:db8:5::/48"},
		MTU:      1250,
	}))

	assert.ElementsMatch(t, []string{
		"-A WG_ACCESS_SERVER_MSS -s 10.44.0.0/24 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1210",
		"-A WG_ACCESS_SERVER_MSS -s 192.168.5.0/24 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1210",
	}, clampsFor(t, "iptables-save"))

	assert.ElementsMatch(t, []string{
		"-A WG_ACCESS_SERVER_MSS -s fd48:4c4:7aa9::/64 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1190",
		"-A WG_ACCESS_SERVER_MSS -s 2001:db8:5::/48 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1190",
	}, clampsFor(t, "ip6tables-save"))
}

// clampsFor returns the clamp rules of one address family, without the jump
// into the chain that precedes them in the mangle table.
func clampsFor(t *testing.T, save string) []string {
	t.Helper()
	var found []string
	for _, rule := range rules(t, save, "mangle") {
		if strings.Contains(rule, "--set-mss") {
			found = append(found, rule)
		}
	}
	return found
}

// What an older start or a crash can leave behind - the chain with a stale
// value, its jump already in place - must come back to exactly one rule with
// the current value, and to nothing at all once the clamp is off.
func TestIPTablesClampRepairsPartialState(t *testing.T) {
	if !netnsTest(t, "iptables", "ip6tables") {
		return
	}

	sh(t, `
		iptables -t mangle -N WG_ACCESS_SERVER_MSS
		iptables -t mangle -A WG_ACCESS_SERVER_MSS -s 10.44.0.0/24 -p tcp -j TCPMSS --set-mss 700
		iptables -t mangle -A FORWARD -j WG_ACCESS_SERVER_MSS
	`)

	options := ForwardingOptions{
		Firewall: FirewallIPTables, CIDR: "10.44.0.0/24", AllowedIPs: []string{"0.0.0.0/0"}, MTU: 1250,
	}
	require.NoError(t, ConfigureForwarding(options))
	assert.Equal(t, []string{
		"-A FORWARD -j WG_ACCESS_SERVER_MSS",
		"-A WG_ACCESS_SERVER_MSS -s 10.44.0.0/24 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1210",
	}, rules(t, "iptables-save", "mangle"))

	options.MTU = 0
	require.NoError(t, ConfigureForwarding(options))
	assert.Empty(t, rules(t, "iptables-save", "mangle"))
}

// chains is a chainManager whose calls fail on demand, and which remembers
// the order they came in: the errors the clamp's removal has to report instead
// of mistaking them for "nothing to remove", and the sequence it must keep -
// a chain that is still jumped to cannot be deleted.
type chains struct {
	exists      bool
	existsErr   error
	deleteErr   error
	deleteChain error
	calls       []string
}

func (c *chains) ChainExists(string, string) (bool, error) {
	c.calls = append(c.calls, "exists")
	return c.exists, c.existsErr
}
func (c *chains) DeleteIfExists(table, chain string, rulespec ...string) error {
	c.calls = append(c.calls, "delete "+table+"/"+chain+" "+strings.Join(rulespec, " "))
	return c.deleteErr
}
func (c *chains) ClearAndDeleteChain(table, chain string) error {
	c.calls = append(c.calls, "clear "+table+"/"+chain)
	return c.deleteChain
}

// The two families are decided apart: their headers differ, so the same MTU
// can leave room for the smallest IPv4 MSS and none for the IPv6 one. Then
// IPv4 is clamped and IPv6 is left alone, each in its own table.
func TestIPTablesClampIsDecidedPerFamily(t *testing.T) {
	if !netnsTest(t, "iptables", "ip6tables") {
		return
	}

	// IPv4 needs 576 for an MSS of 536, IPv6 596: between the two, only IPv4 fits.
	for _, mtu := range []int{576, 580, 595} {
		require.NoError(t, ConfigureForwarding(ForwardingOptions{
			Firewall: FirewallIPTables,
			CIDR:     "10.44.0.0/24",
			CIDRv6:   "fd44::/64",
			MTU:      mtu,
		}), "an MTU of %d", mtu)

		assert.ElementsMatch(t, []string{
			"-A FORWARD -j WG_ACCESS_SERVER_MSS",
			fmt.Sprintf("-A WG_ACCESS_SERVER_MSS -s 10.44.0.0/24 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss %d", mtu-40),
		}, rules(t, "iptables-save", "mangle"), "IPv4 at an MTU of %d", mtu)
		assert.Empty(t, rules(t, "ip6tables-save", "mangle"), "IPv6 at an MTU of %d", mtu)
	}

	// One byte lower, neither fits; one byte higher, both do.
	require.NoError(t, ConfigureForwarding(ForwardingOptions{
		Firewall: FirewallIPTables, CIDR: "10.44.0.0/24", CIDRv6: "fd44::/64", MTU: 575,
	}))
	assert.Empty(t, rules(t, "iptables-save", "mangle"))
	assert.Empty(t, rules(t, "ip6tables-save", "mangle"))

	require.NoError(t, ConfigureForwarding(ForwardingOptions{
		Firewall: FirewallIPTables, CIDR: "10.44.0.0/24", CIDRv6: "fd44::/64", MTU: 596,
	}))
	assert.NotEmpty(t, rules(t, "iptables-save", "mangle"))
	assert.NotEmpty(t, rules(t, "ip6tables-save", "mangle"))
}

// The one state removeMSSChain cannot clean up - a jump whose chain is gone -
// is one iptables does not let anybody create: a rule may not name a chain that
// is not there, which is what makes the lookup enough to decide both.
func TestIPTablesRefusesAJumpToAMissingChain(t *testing.T) {
	if !netnsTest(t, "iptables", "ip6tables") {
		return
	}

	// Let the table exist, so that the jump is what has to fail.
	sh(t, `iptables -t mangle -A FORWARD -j ACCEPT && iptables -t mangle -D FORWARD -j ACCEPT`)

	out, err := exec.Command("iptables", "-t", "mangle", "-A", "FORWARD", "-j", mssChain).CombinedOutput()
	require.Error(t, err, "iptables accepted a jump to a chain that does not exist")
	t.Logf("iptables refused with: %s", strings.TrimSpace(string(out)))
	assert.Empty(t, rules(t, "iptables-save", "mangle"))
}

func TestRemoveMSSChainErrors(t *testing.T) {
	for _, tc := range []struct {
		name    string
		chains  chains
		wantErr string
	}{
		{"no chain to remove", chains{exists: false}, ""},
		{"the chain cannot be looked up", chains{existsErr: errors.New("xtables lock")}, "failed to look for"},
		{"the jump cannot be removed", chains{exists: true, deleteErr: errors.New("busy")}, "failed to remove the jump"},
		{"the chain cannot be removed", chains{exists: true, deleteChain: errors.New("referenced")}, "failed to remove WG_ACCESS_SERVER_MSS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := removeMSSChain(&tc.chains)
			if tc.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

// The removal goes in the only order iptables allows: the jump first, the chain
// after it. Reversed, the chain would still be referenced and the removal would
// fail - and a lookup that failed must stop the whole thing, not look like an
// already-empty table.
func TestRemoveMSSChainKeepsTheOrder(t *testing.T) {
	for _, tc := range []struct {
		name    string
		chains  chains
		want    []string
		wantErr string
	}{
		{
			name:   "the jump goes before the chain",
			chains: chains{exists: true},
			want:   []string{"exists", "delete mangle/FORWARD -j " + mssChain, "clear mangle/" + mssChain},
		},
		{
			name:   "nothing is touched once the chain is found to be missing",
			chains: chains{exists: false},
			want:   []string{"exists"},
		},
		{
			name:    "a failed lookup touches nothing",
			chains:  chains{existsErr: errors.New("xtables lock")},
			want:    []string{"exists"},
			wantErr: "failed to look for",
		},
		{
			name:    "a jump that cannot be removed stops before the chain",
			chains:  chains{exists: true, deleteErr: errors.New("busy")},
			want:    []string{"exists", "delete mangle/FORWARD -j " + mssChain},
			wantErr: "failed to remove the jump",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := removeMSSChain(&tc.chains)
			assert.Equal(t, tc.want, tc.chains.calls, "the calls made, in order")
			if tc.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

// The clamp goes with the rest when the backend changes: the nftables ruleset
// is written from scratch and knows nothing about an iptables chain, so the
// chain has to go. Coming back sets it up again.
func TestIPTablesClampFollowsTheBackend(t *testing.T) {
	if !netnsTest(t, "iptables", "ip6tables", "nft") {
		return
	}

	options := ForwardingOptions{
		Firewall: FirewallIPTables, CIDR: "10.44.0.0/24", AllowedIPs: []string{"0.0.0.0/0"}, MTU: 1250,
	}
	require.NoError(t, ConfigureForwarding(options))
	require.NotEmpty(t, rules(t, "iptables-save", "mangle"))

	options.Firewall = FirewallNftables
	require.NoError(t, ConfigureForwarding(options))
	assert.Empty(t, rules(t, "iptables-save", "mangle"))
	assert.Empty(t, rules(t, "ip6tables-save", "mangle"))

	options.Firewall = FirewallIPTables
	require.NoError(t, ConfigureForwarding(options))
	assert.NotEmpty(t, rules(t, "iptables-save", "mangle"))
}

// Switching to the other backend removes our rules, and the clamp is one of
// them: a leftover rule would keep rewriting the MSS of clients the nftables
// ruleset no longer serves.
func TestIPTablesClampIsRemoved(t *testing.T) {
	if !netnsTest(t, "iptables", "ip6tables") {
		return
	}

	err := ConfigureForwarding(ForwardingOptions{
		Firewall: FirewallIPTables, CIDR: "10.44.0.0/24", AllowedIPs: []string{"0.0.0.0/0"}, MTU: 1250,
	})
	require.NoError(t, err)
	require.NotEmpty(t, rules(t, "iptables-save", "mangle"))

	removeIPTables()
	assert.Empty(t, rules(t, "iptables-save", "mangle"))
}

// Starting again replaces the rules of the previous start instead of adding
// to them - the allowed networks of a moment ago must stop applying.
func TestIPTablesRulesAreReplaced(t *testing.T) {
	if !netnsTest(t, "iptables", "ip6tables") {
		return
	}

	options := ForwardingOptions{
		Firewall: FirewallIPTables, GatewayIface: "eth0", CIDR: "10.44.0.0/24",
		NAT44: true, AllowedIPs: []string{"192.168.1.0/24"},
	}
	require.NoError(t, ConfigureForwarding(options))

	options.AllowedIPs = []string{"10.9.0.0/16"}
	require.NoError(t, ConfigureForwarding(options))

	assert.Equal(t, []string{
		"-A FORWARD -j WG_ACCESS_SERVER_FORWARD",
		"-A WG_ACCESS_SERVER_CLIENTS -d 10.9.0.0/16 -j ACCEPT",
		"-A WG_ACCESS_SERVER_CLIENTS -j REJECT --reject-with icmp-port-unreachable",
		"-A WG_ACCESS_SERVER_FORWARD -s 10.44.0.0/24 -j WG_ACCESS_SERVER_CLIENTS",
	}, rules(t, "iptables-save", "filter"))
}

// Traffic from a network behind a device is that device's traffic: it goes
// through the same rules as the VPN network - isolation, the allowed
// networks, the final reject - instead of past them. Only answers to a
// client that reached into the network come back regardless. Every client
// may still reach the network.
func TestIPTablesRoutedNetworks(t *testing.T) {
	if !netnsTest(t, "iptables", "ip6tables") {
		return
	}

	err := ConfigureForwarding(ForwardingOptions{
		Firewall:        FirewallIPTables,
		CIDR:            "10.44.0.0/24",
		CIDRv6:          "fd48:4c4:7aa9::/64",
		NAT44:           false,
		NAT66:           true,
		ClientIsolation: true,
		AllowedIPs:      []string{"192.168.1.0/24", "2001:db8::/32"},
		Routed:          []string{"192.168.5.0/24", "2001:db8:5::/48"},
	})
	require.NoError(t, err)

	assert.Equal(t, []string{
		"-A FORWARD -j WG_ACCESS_SERVER_FORWARD",
		"-A WG_ACCESS_SERVER_CLIENTS -d 10.44.0.0/24 -j REJECT --reject-with icmp-port-unreachable",
		"-A WG_ACCESS_SERVER_CLIENTS -d 192.168.1.0/24 -j ACCEPT",
		"-A WG_ACCESS_SERVER_CLIENTS -d 192.168.5.0/24 -j ACCEPT",
		"-A WG_ACCESS_SERVER_CLIENTS -j REJECT --reject-with icmp-port-unreachable",
		"-A WG_ACCESS_SERVER_FORWARD -s 192.168.5.0/24 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"-A WG_ACCESS_SERVER_FORWARD -s 10.44.0.0/24 -j WG_ACCESS_SERVER_CLIENTS",
		"-A WG_ACCESS_SERVER_FORWARD -s 192.168.5.0/24 -j WG_ACCESS_SERVER_CLIENTS",
		// without NAT the answers come back to the clients' own addresses,
		// and to the networks behind their devices
		"-A WG_ACCESS_SERVER_FORWARD -s 192.168.1.0/24 -d 10.44.0.0/24 -j ACCEPT",
		"-A WG_ACCESS_SERVER_FORWARD -s 192.168.1.0/24 -d 192.168.5.0/24 -j ACCEPT",
	}, rules(t, "iptables-save", "filter"))

	assert.Equal(t, []string{
		"-A FORWARD -j WG_ACCESS_SERVER_FORWARD",
		"-A WG_ACCESS_SERVER_CLIENTS -d fd48:4c4:7aa9::/64 -j REJECT --reject-with icmp6-port-unreachable",
		"-A WG_ACCESS_SERVER_CLIENTS -d 2001:db8::/32 -j ACCEPT",
		"-A WG_ACCESS_SERVER_CLIENTS -d 2001:db8:5::/48 -j ACCEPT",
		"-A WG_ACCESS_SERVER_CLIENTS -j REJECT --reject-with icmp6-port-unreachable",
		"-A WG_ACCESS_SERVER_FORWARD -s 2001:db8:5::/48 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"-A WG_ACCESS_SERVER_FORWARD -s fd48:4c4:7aa9::/64 -j WG_ACCESS_SERVER_CLIENTS",
		"-A WG_ACCESS_SERVER_FORWARD -s 2001:db8:5::/48 -j WG_ACCESS_SERVER_CLIENTS",
	}, rules(t, "ip6tables-save", "filter"))

	// switching to nftables takes all three chains away
	removeIPTables()
	assert.Empty(t, rules(t, "iptables-save", "filter"))
	assert.Empty(t, rules(t, "ip6tables-save", "filter"))
}

// rules returns the rules of one table, in order.
func rules(t *testing.T, save string, table string) []string {
	t.Helper()
	out, err := exec.Command(save, "-t", table).Output()
	require.NoError(t, err)

	var found []string
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "-A ") {
			found = append(found, strings.TrimSpace(line))
		}
	}
	return found
}

// The rules are built again whenever a routed network or a policy member
// changes. At no point during that may the chain be without its rejects: a
// packet that arrives in between would be forwarded to a network it may not
// reach, or to another client despite the isolation.
func TestIPTablesRebuildKeepsTheRejects(t *testing.T) {
	if !netnsTest(t, "iptables", "ip6tables") {
		return
	}

	options := ForwardingOptions{
		Firewall: FirewallIPTables, GatewayIface: "eth0", CIDR: "10.44.0.0/24",
		NAT44: true, ClientIsolation: true, AllowedIPs: []string{"192.168.1.0/24"},
	}
	routes := func(n int) []string {
		var routed []string
		for i := range n {
			routed = append(routed, fmt.Sprintf("10.%d.0.0/16", 100+i))
		}
		return routed
	}
	options.Routed = routes(20)
	require.NoError(t, ConfigureForwarding(options))

	done := make(chan error)
	go func() {
		for i := range 30 {
			options.Routed = routes(20 + i%2)
			if err := ConfigureForwarding(options); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()

	jump := "-A WG_ACCESS_SERVER_FORWARD -s 10.44.0.0/24 -j WG_ACCESS_SERVER_CLIENTS"
	routedJump := "-A WG_ACCESS_SERVER_FORWARD -s 10.100.0.0/16 -j WG_ACCESS_SERVER_CLIENTS"
	isolation := "-A WG_ACCESS_SERVER_CLIENTS -d 10.44.0.0/24 -j REJECT --reject-with icmp-port-unreachable"
	final := "-A WG_ACCESS_SERVER_CLIENTS -j REJECT --reject-with icmp-port-unreachable"
	snapshots, open := 0, 0
	for {
		select {
		case err := <-done:
			require.NoError(t, err)
			require.Positive(t, snapshots)
			assert.Zero(t, open, "%d of %d snapshots during the rebuilds lacked a reject", open, snapshots)
			return
		default:
		}
		found := rules(t, "iptables-save", "filter")
		snapshots++
		if !slices.Contains(found, jump) || !slices.Contains(found, routedJump) ||
			!slices.Contains(found, isolation) || !slices.Contains(found, final) {
			open++
		}
	}
}

// A rebuild that fails changes nothing: the rules of before stay in force
// instead of a chain that is half built or empty.
func TestIPTablesFailedRebuildKeepsTheRules(t *testing.T) {
	if !netnsTest(t, "iptables", "ip6tables") {
		return
	}

	options := ForwardingOptions{
		Firewall: FirewallIPTables, GatewayIface: "eth0", CIDR: "10.44.0.0/24",
		NAT44: true, AllowedIPs: []string{"192.168.1.0/24"},
	}
	require.NoError(t, ConfigureForwarding(options))
	before := rules(t, "iptables-save", "filter")

	options.AllowedIPs = []string{"10.9.0.0/16"}
	options.GatewayIface = "eth0\n-A WG_ACCESS_SERVER_FORWARD -j ACCEPT"
	require.Error(t, ConfigureForwarding(options))

	assert.Equal(t, before, rules(t, "iptables-save", "filter"))
}

// A kernel without the TCPMSS target costs the clamp, not the server: the
// rules that decide where the clients may go are set up as always.
func TestIPTablesWithoutTCPMSSStillForwards(t *testing.T) {
	if !netnsTest(t, "iptables", "ip6tables") {
		return
	}

	// A restore that refuses the mangle table stands in for such a kernel
	dir := t.TempDir()
	for _, command := range []string{"iptables-restore", "ip6tables-restore"} {
		path, err := exec.LookPath(command)
		require.NoError(t, err)
		script := "#!/bin/sh\ninput=$(cat)\ncase \"$input\" in *TCPMSS*) echo 'unknown option \"--set-mss\"' >&2; exit 2;; esac\n" +
			"printf '%s\\n' \"$input\" | " + path + " \"$@\"\n"
		require.NoError(t, os.WriteFile(filepath.Join(dir, command), []byte(script), 0o755))
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	require.NoError(t, ConfigureForwarding(ForwardingOptions{
		Firewall: FirewallIPTables, GatewayIface: "eth0",
		CIDR: "10.44.0.0/24", CIDRv6: "fd44::/64", NAT44: true, NAT66: true,
		AllowedIPs: []string{"0.0.0.0/0", "::/0"}, MTU: 1420,
	}))

	for _, save := range []string{"iptables-save", "ip6tables-save"} {
		assert.Contains(t, rules(t, save, "filter"), "-A FORWARD -j WG_ACCESS_SERVER_FORWARD")
		assert.NotContains(t, strings.Join(rules(t, save, "mangle"), "\n"), "TCPMSS")
	}
}
