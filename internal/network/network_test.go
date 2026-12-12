package network

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/coreos/go-iptables/iptables"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ConfigureForwarding runs again on every routed network and policy change,
// and the MTU does not change with them: a warning logged there would repeat
// on every rebuild. It belongs to the caller, which says it once at startup.
func TestConfigureForwardingDoesNotLogTheMTU(t *testing.T) {
	if !netnsTest(t, "iptables", "ip6tables") {
		return
	}

	var log bytes.Buffer
	logger := logrus.New()
	logger.Out = &log
	previous := logrus.StandardLogger().Out
	logrus.SetOutput(logger.Out)
	defer logrus.SetOutput(previous)

	// A tunnel far too small for any MSS: MTUWarnings has plenty to say.
	options := ForwardingOptions{
		Firewall: FirewallIPTables, CIDR: "10.44.0.0/24", AllowedIPs: []string{"0.0.0.0/0"}, MTU: 400,
	}
	require.NotEmpty(t, options.MTUWarnings())
	for range 3 {
		require.NoError(t, ConfigureForwarding(options))
	}

	assert.NotContains(t, log.String(), "not clamping")
	assert.NotContains(t, log.String(), "tunnel MTU")
}

// The MSS a client may advertise is what the tunnel carries minus the fixed
// headers, as RFC 6691 prescribes. A tunnel that cannot carry the smallest MSS
// a stack accepts yields nothing: clamping below it is not a repair, and
// TCPMSS is not documented for it.
func TestMSSFor(t *testing.T) {
	tests := []struct {
		name  string
		f     family
		mtu   int
		want  int
		clamp bool
	}{
		{"unset MTU", family{protocol: iptables.ProtocolIPv4}, 0, 0, false},
		{"IPv4", family{protocol: iptables.ProtocolIPv4}, 1250, 1210, true},
		{"IPv6 headers are longer", family{protocol: iptables.ProtocolIPv6}, 1250, 1190, true},
		{"a larger tunnel allows more", family{protocol: iptables.ProtocolIPv4}, 1420, 1380, true},
		// The floor is 536 for both families: TCPMSS is documented from it,
		// and no stack accepts less. IPv6 reaches it at a larger MTU.
		{"the smallest IPv4 clamp", family{protocol: iptables.ProtocolIPv4}, 576, 536, true},
		{"the smallest IPv6 clamp", family{protocol: iptables.ProtocolIPv6}, 596, 536, true},
		{"one byte short of the floor", family{protocol: iptables.ProtocolIPv4}, 575, 0, false},
		{"one byte short of the floor, IPv6", family{protocol: iptables.ProtocolIPv6}, 595, 0, false},
		{"a tunnel far too small", family{protocol: iptables.ProtocolIPv4}, 400, 0, false},
		{"a tunnel with no room at all", family{protocol: iptables.ProtocolIPv4}, 40, 0, false},
		// The MSS option is a 16-bit field, but the packet around it limits
		// the value long before that: an IPv4 total length counts its
		// headers, an IPv6 payload length only what follows its own.
		{"an MTU that fills the IPv4 packet", family{protocol: iptables.ProtocolIPv4}, 65535, 65495, true},
		{"an MTU that fills the IPv6 packet", family{protocol: iptables.ProtocolIPv6}, 65535, 65475, true},
		{"an IPv4 MTU beyond the packet", family{protocol: iptables.ProtocolIPv4}, 70000, 65495, true},
		{"an IPv6 MTU beyond the packet", family{protocol: iptables.ProtocolIPv6}, 70000, 65515, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, clamp := tc.f.mssFor(tc.mtu)
			if got != tc.want || clamp != tc.clamp {
				t.Fatalf("mssFor(%d) = %d, %t; want %d, %t", tc.mtu, got, clamp, tc.want, tc.clamp)
			}
		})
	}
}

// What the tunnel MTU cannot carry. IPv4 has no link minimum, so a small MTU
// draws no warning there as long as the clamp still fits; IPv6 has one, and it
// is about the family being configured - a server without an IPv6 network says
// nothing about IPv6.
func TestMTUWarnings(t *testing.T) {
	v4 := func(mtu int) ForwardingOptions {
		return ForwardingOptions{CIDR: "10.44.0.0/24", AllowedIPs: []string{"0.0.0.0/0"}, MTU: mtu}
	}
	v6 := func(mtu int) ForwardingOptions {
		return ForwardingOptions{CIDRv6: "fd48:4c4:7aa9::/64", AllowedIPs: []string{"::/0"}, MTU: mtu}
	}

	// 600 is a poor IPv4 tunnel but not a broken one: the clamp is 560.
	assert.Empty(t, v4(600).MTUWarnings())
	assert.Empty(t, v4(1250).MTUWarnings())

	// Below the floor there is nothing to clamp to.
	warnings := v4(575).MTUWarnings()
	require.Len(t, warnings, 1)
	assert.Contains(t, warnings[0], "not clamping the ip MSS")
	assert.Contains(t, warnings[0], "536")

	// IPv6 is required to carry 1280 unless the layer below fragments, and
	// the clamp only fixes TCP. Below 1280 it still clamps.
	warnings = v6(1250).MTUWarnings()
	require.Len(t, warnings, 1)
	assert.Contains(t, warnings[0], "1280")
	assert.Contains(t, warnings[0], "TCP only")

	// One warning for the family, however many networks it has.
	both := v4(1250)
	both.CIDRv6 = "fd48:4c4:7aa9::/64"
	assert.Len(t, both.MTUWarnings(), 1)

	// An IPv6 tunnel too small for any MSS says both things.
	warnings = v6(595).MTUWarnings()
	require.Len(t, warnings, 2)

	assert.Empty(t, v4(0).MTUWarnings())
}

// The boundaries are exact: the smallest MSS a stack accepts is still clamped
// to, one byte less of tunnel is not.
func TestMSSForSmallTunnels(t *testing.T) {
	for _, tc := range []struct {
		f    family
		mtu  int
		want int
	}{{family{protocol: iptables.ProtocolIPv4}, 576, 536}, {family{protocol: iptables.ProtocolIPv6}, 596, 536}} {
		mss, ok := tc.f.mssFor(tc.mtu)
		require.True(t, ok)
		assert.Equal(t, tc.want, mss)

		_, ok = tc.f.mssFor(tc.mtu - 1)
		assert.False(t, ok, "an MTU of %d must not be clamped", tc.mtu-1)
	}
}

func TestParseAddresses(t *testing.T) {
	tests := []struct {
		name         string
		addresses    string
		want         []netip.Addr
		wantUnusable []string
	}{
		{
			name:      "dual stack prefixes",
			addresses: "10.44.0.2/32, fd48:4c4:7aa9::2/128",
			want:      []netip.Addr{netip.MustParseAddr("10.44.0.2"), netip.MustParseAddr("fd48:4c4:7aa9::2")},
		},
		{
			name:      "IPv4 only",
			addresses: "10.44.0.2/32",
			want:      []netip.Addr{netip.MustParseAddr("10.44.0.2")},
		},
		{
			// A row written by hand or by an older version can hold a bare
			// address. It must still count as taken, otherwise the address
			// gets handed out to a second device.
			name:      "bare address without a prefix",
			addresses: "10.44.0.2",
			want:      []netip.Addr{netip.MustParseAddr("10.44.0.2")},
		},
		{
			name:         "unusable entry next to a good one",
			addresses:    "not-an-address, 10.44.0.2/32",
			want:         []netip.Addr{netip.MustParseAddr("10.44.0.2")},
			wantUnusable: []string{"not-an-address"},
		},
		{
			name:         "empty address",
			addresses:    "",
			wantUnusable: []string{""},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, unusable := ParseAddresses(tt.addresses)

			if len(got) != len(tt.want) {
				t.Fatalf("ParseAddresses(%q) = %v, want %v", tt.addresses, got, tt.want)
			}
			for i, addr := range got {
				if addr != tt.want[i] {
					t.Errorf("address %d = %v, want %v", i, addr, tt.want[i])
				}
			}

			if len(unusable) != len(tt.wantUnusable) {
				t.Fatalf("unusable entries = %q, want %q", unusable, tt.wantUnusable)
			}
			for i, entry := range unusable {
				if entry != tt.wantUnusable[i] {
					t.Errorf("unusable entry %d = %q, want %q", i, entry, tt.wantUnusable[i])
				}
			}
		})
	}
}
