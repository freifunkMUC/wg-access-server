//go:build linux

package network

import (
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// answersTopology builds two clients with VPN addresses and a host in a
// network behind the server, each in a namespace of its own.
func answersTopology(t *testing.T) {
	t.Helper()
	sh(t, `
		set -e
		[ -e /run/wg-access-server-test ] || { mount -t tmpfs none /run && mkdir /run/netns && touch /run/wg-access-server-test; }
		ip link set lo up
		sysctl -qw net.ipv4.ip_forward=1
		for client in 2 3; do
			ip netns add client$client
			ip link add c$client type veth peer name eth0 netns client$client
			ip link set c$client up
			ip addr add 10.44.0.1 peer 10.44.0.$client dev c$client
			ip -n client$client link set lo up
			ip -n client$client link set eth0 up
			ip -n client$client addr add 10.44.0.$client peer 10.44.0.1 dev eth0
			ip -n client$client route add default via 10.44.0.1
		done
		ip netns add behind
		ip link add b0 type veth peer name eth0 netns behind
		ip link set b0 up
		ip addr add 10.0.5.1/24 dev b0
		ip -n behind link set lo up
		ip -n behind link set eth0 up
		ip -n behind addr add 10.0.5.10/24 dev eth0
		ip -n behind route add default via 10.0.5.1
	`)
}

// reaches reports whether a ping from the namespace gets an answer.
func reaches(namespace, address string) bool {
	return exec.Command("ip", "netns", "exec", namespace, "ping", "-c", "1", "-W", "1", address).Run() == nil
}

// Without NAT the rules let the answers from a policy's networks back to its
// members. A policy network may contain VPN addresses - 10.0.0.0/8 does - so
// those rules must carry answers only: a client of another policy whose
// address lies in the network must not get to the members through them, while
// it still answers a member that may reach it.
func TestAnswersWithoutNATOnTheWire(t *testing.T) {
	if !netnsTest(t, "nft", "ip", "unshare", "ping") {
		return
	}
	answersTopology(t)

	require.NoError(t, ConfigureForwarding(ForwardingOptions{
		Firewall: FirewallNftables, CIDR: "10.44.0.0/24", AllowedIPs: []string{"10.0.5.0/24"},
		ServerAddresses: []string{"10.44.0.1"},
		Policies: []Policy{
			{Name: "contractors", AllowedIPs: []string{"10.0.5.0/24"}, Members: []string{"10.44.0.2/32"}},
			{Name: "staff", AllowedIPs: []string{"10.0.0.0/8"}, Members: []string{"10.44.0.3/32"}},
		},
	}))

	assert.True(t, reaches("client2", "10.0.5.10"), "a contractor reaches the network of its policy")
	assert.True(t, reaches("client3", "10.0.5.10"), "staff reaches a network of its policy")
	assert.False(t, reaches("client2", "10.44.0.3"), "a contractor must not open a connection to staff")
	assert.True(t, reaches("client3", "10.44.0.2"), "staff reaches a contractor, whose answer comes back")
}

// The same for the allowed networks of everybody: an allowed address inside
// the VPN network can be reached, and does not get to open connections to the
// clients in return.
func TestAllowedAnswersWithoutNATOnTheWire(t *testing.T) {
	if !netnsTest(t, "nft", "ip", "unshare", "ping") {
		return
	}
	answersTopology(t)

	require.NoError(t, ConfigureForwarding(ForwardingOptions{
		Firewall: FirewallNftables, CIDR: "10.44.0.0/24", AllowedIPs: []string{"10.44.0.3/32", "10.0.5.0/24"},
	}))

	assert.True(t, reaches("client2", "10.0.5.10"))
	assert.True(t, reaches("client2", "10.44.0.3"), "the allowed address answers")
	assert.False(t, reaches("client3", "10.44.0.2"), "the allowed address must not open a connection to a client")
}
