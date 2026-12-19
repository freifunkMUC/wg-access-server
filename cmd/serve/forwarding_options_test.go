package serve

import (
	"testing"

	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"

	"github.com/freifunkMUC/wg-access-server/internal/config"
	"github.com/freifunkMUC/wg-access-server/internal/devices"
	"github.com/freifunkMUC/wg-access-server/internal/network"
)

// The tunnel MTU reaches the rules from wireguard.mtu, together with the
// networks behind devices: the clamp is sized from the first and covers the
// second, and a wiring mistake would leave it silently at zero - no clamp.
func TestForwardingOptionsCarriesTheTunnelMTU(t *testing.T) {
	for _, mtu := range []int{1250, 1420} {
		conf := &config.AppConfig{}
		conf.VPN.CIDR = "10.44.0.0/24"
		conf.VPN.Firewall = network.FirewallIPTables
		conf.WireGuard.MTU = mtu

		state := devices.FirewallState{
			Routed:   []string{"192.168.5.0/24"},
			Policies: map[string][]string{"staff": {"10.44.0.2/32"}},
		}
		conf.VPN.Policies = map[string]config.PolicyConfig{
			"staff": {AllowedIPs: []string{"192.168.9.0/24"}},
		}

		got := forwardingOptions(conf, vpnAddresses(conf), state)

		if got.MTU != mtu {
			t.Errorf("MTU = %d, want the configured %d", got.MTU, mtu)
		}
		if got.Firewall != network.FirewallIPTables {
			t.Errorf("Firewall = %q, want the configured backend", got.Firewall)
		}
		if len(got.Routed) != 1 || got.Routed[0] != "192.168.5.0/24" {
			t.Errorf("Routed = %v, want the network behind the device", got.Routed)
		}
		if len(got.ServerAddresses) != 1 || got.ServerAddresses[0] != "10.44.0.1" {
			t.Errorf("ServerAddresses = %v, want the server's own address", got.ServerAddresses)
		}
		if len(got.Policies) != 1 || got.Policies[0].Name != "staff" || len(got.Policies[0].Members) != 1 {
			t.Errorf("Policies = %+v, want the one configured policy with its member", got.Policies)
		}
		// vpnAddresses appends the server's address to what clients may reach.
		if len(got.AllowedIPs) != 1 || got.AllowedIPs[0] != "10.44.0.1/32" {
			t.Errorf("AllowedIPs = %v, want the server address", got.AllowedIPs)
		}
	}
}

// The server's address is where the DNS proxy answers, so clients reach it
// whatever an access policy says.
func TestForwardingOptionsNameTheServerAddress(t *testing.T) {
	conf := &config.AppConfig{}
	conf.VPN.CIDR = "10.44.0.0/24"
	conf.VPN.CIDRv6 = "fd48:4c4:7aa9::/64"

	got := forwardingOptions(conf, vpnAddresses(conf), devices.FirewallState{})

	want := []string{"10.44.0.1", "fd48:4c4:7aa9::1"}
	if len(got.ServerAddresses) != len(want) {
		t.Fatalf("ServerAddresses = %v, want %v", got.ServerAddresses, want)
	}
	for i, address := range want {
		if got.ServerAddresses[i] != address {
			t.Errorf("ServerAddresses[%d] = %q, want %q", i, got.ServerAddresses[i], address)
		}
	}
}

// The MTU warnings are said once, by the caller, and only when there is a
// firewall of ours: with vpn.firewall none nothing clamps, so "not clamping"
// would be a warning about something that was never going to happen.
func TestWarnTunnelMTU(t *testing.T) {
	for _, tc := range []struct {
		name     string
		firewall string
		mtu      int
		want     int // warnings expected
	}{
		{"a tunnel too small for any MSS is reported", network.FirewallIPTables, 400, 1},
		{"a working tunnel is not reported", network.FirewallIPTables, 1250, 0},
		{"nothing is said with no firewall at all", network.FirewallNone, 400, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := &config.AppConfig{}
			conf.VPN.CIDR = "10.44.0.0/24"
			conf.VPN.Firewall = tc.firewall
			conf.WireGuard.MTU = tc.mtu

			hook := logrustest.NewLocal(logrus.StandardLogger())
			defer hook.Reset()

			warnTunnelMTU(forwardingOptions(conf, vpnAddresses(conf), devices.FirewallState{}))

			if got := len(warnings(hook)); got != tc.want {
				t.Errorf("%d warnings, want %d: %v", got, tc.want, warnings(hook))
			}
		})
	}
}
