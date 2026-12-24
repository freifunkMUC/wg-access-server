package devices

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/freifunkMUC/wg-access-server/internal/storage"
)

// A device holding the subnet's broadcast address can send through the tunnel
// but never receives anything: the server resolves that address on its own
// interface instead of encapsulating it for the peer, and the device looks
// healthy while it does. The allocator has to pass it by, like the network
// and the server address.
func TestAllocationSkipsTheBroadcastAddress(t *testing.T) {
	manager := New(&fakeWgInterface{}, storage.NewMemoryStorage(), "10.44.0.0/29", "")

	// .0 is the network address, .1 the server's and .7 the broadcast
	// address, which leaves five addresses for clients.
	for i := 1; i <= 5; i++ {
		device, err := manager.AddDevice(testIdentity("user"), fmt.Sprintf("device%d", i), testPublicKey(i), "", false, "", "")
		if err != nil {
			t.Fatalf("device %d: %v", i, err)
		}
		if device.Address == "10.44.0.7/32" {
			t.Errorf("device %d got the broadcast address %q", i, device.Address)
		}
	}

	_, err := manager.AddDevice(testIdentity("user"), "one-too-many", testPublicKey(6), "", false, "", "")
	if err == nil {
		t.Fatal("the subnet handed out a sixth address, so the broadcast address is still in the pool")
	}
	if !strings.Contains(err.Error(), "no free IP addresses") {
		t.Errorf("got %v, want the pool to be reported as exhausted", err)
	}
}

// The manual assignment takes an address from the user, so it has to refuse
// the broadcast address as well - otherwise the import of an exported device
// can put a client back on it.
func TestManualBroadcastAddressIsRejected(t *testing.T) {
	manager := New(&fakeWgInterface{}, storage.NewMemoryStorage(), "10.44.0.0/24", "")

	_, err := manager.AddDevice(testIdentity("user"), "laptop", testPublicKey(1), "", true, "10.44.0.255", "")
	if err == nil {
		t.Fatal("the broadcast address was accepted as a manual address")
	}
	if !strings.Contains(err.Error(), "reserved") {
		t.Errorf("got %v, want the address to be reported as reserved", err)
	}
}

func TestBroadcastIPv4(t *testing.T) {
	tests := []struct {
		prefix string
		want   string
	}{
		{prefix: "10.44.0.0/24", want: "10.44.0.255"},
		{prefix: "10.44.0.0/29", want: "10.44.0.7"},
		{prefix: "10.44.0.0/20", want: "10.44.15.255"},
		{prefix: "10.0.0.0/8", want: "10.255.255.255"},
		{prefix: "192.0.2.0/31", want: "192.0.2.1"},
		{prefix: "192.0.2.7/32", want: "192.0.2.7"},
	}

	for _, test := range tests {
		t.Run(test.prefix, func(t *testing.T) {
			got := broadcastIPv4(netip.MustParsePrefix(test.prefix))
			if got.String() != test.want {
				t.Errorf("broadcastIPv4(%s) = %s, want %s", test.prefix, got, test.want)
			}
		})
	}
}
