package devices

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/freifunkMUC/wg-embed/pkg/wgembed"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/freifunkMUC/wg-access-server/internal/storage"
)

// callLog records in which order the interface and the firewall were told.
type callLog struct {
	mu    sync.Mutex
	calls []string
}

func (l *callLog) add(call string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, call)
}

func (l *callLog) list() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string{}, l.calls...)
}

// loggingInterface notes every peer that is configured.
type loggingInterface struct {
	*countingInterface
	log *callLog
}

func (l loggingInterface) AddPeer(publicKey, presharedKey string, allowedIPs []string) error {
	l.log.add("peer")
	return l.countingInterface.AddPeer(publicKey, presharedKey, allowedIPs)
}

// switchable is a flag a test flips while the manager's loops read it.
type switchable struct {
	mu sync.Mutex
	on bool
}

func (s *switchable) set(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.on = on
}

func (s *switchable) get() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.on
}

// firewallOrderManager is a manager with the device of one policy member in
// storage, whose firewall update fails for as long as failing is on.
func firewallOrderManager(t *testing.T, failing *switchable) (*DeviceManager, *countingInterface, *callLog) {
	t.Helper()
	s := storage.NewMemoryStorage()
	require.NoError(t, s.Open())
	require.NoError(t, s.SaveUser(&storage.User{Subject: "alice", Policies: "contractors"}))
	require.NoError(t, s.Save(&storage.Device{Owner: "alice", Name: "laptop", PublicKey: testDeviceKey(t, 1), Address: "10.44.0.2/32"}))

	log := &callLog{}
	wg := &countingInterface{WireGuardInterface: wgembed.NewNoOpInterface(), peers: map[string]wgtypes.Peer{}}
	manager := New(loggingInterface{wg, log}, s, "10.44.0.0/24", "", WithFirewallSync(func(state FirewallState) error {
		if failing.get() {
			return errors.New("the rules could not be loaded")
		}
		if len(state.Policies["contractors"]) > 0 {
			log.add("rules")
		}
		return nil
	}))
	return manager, wg, log
}

// The rules name a policy's members before any of them has a peer. The other
// way round a member is, until the rules follow, a client outside every
// policy and gets what vpn.allowedIPs gives everybody.
func TestSyncUpdatesTheFirewallBeforeAddingPeers(t *testing.T) {
	manager, _, log := firewallOrderManager(t, &switchable{})

	require.NoError(t, manager.sync())
	assert.Equal(t, []string{"rules", "peer"}, log.list())
}

// When the rules cannot be brought up to date, no peer is added - and the
// sync is tried again by itself, so that an error that passes delays the
// device instead of leaving it out until the next change.
func TestSyncAddsNoPeersWithoutFirewallAndRetries(t *testing.T) {
	delay := resyncRetryDelay
	resyncRetryDelay = 20 * time.Millisecond
	t.Cleanup(func() { resyncRetryDelay = delay })

	failing := &switchable{on: true}
	manager, wg, log := firewallOrderManager(t, failing)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	require.NoError(t, manager.StartSync(ctx, false, false, time.Hour), "a failing firewall update must not keep the server from starting")
	assert.Empty(t, log.list(), "no peer without its rules")
	assert.Zero(t, wg.addCount())

	failing.set(false)
	require.Eventually(t, func() bool { return wg.addCount() == 1 }, 5*time.Second, 10*time.Millisecond, "the sync is retried")
	assert.Equal(t, []string{"rules", "peer"}, log.list())
}

// A peer that is already there stays when the rules cannot be updated: the
// rules in place are the ones it was added under.
func TestSyncKeepsPeersWhenTheFirewallUpdateFails(t *testing.T) {
	failing := &switchable{}
	manager, wg, _ := firewallOrderManager(t, failing)
	require.NoError(t, manager.sync())
	require.Equal(t, 1, wg.addCount())

	require.NoError(t, manager.storage.Save(&storage.Device{Owner: "alice", Name: "phone", PublicKey: testDeviceKey(t, 2), Address: "10.44.0.3/32"}))
	failing.set(true)
	require.NoError(t, manager.sync())
	assert.Equal(t, 1, wg.addCount(), "the second device waits for its rules")
	assert.NotNil(t, wg.allowedIPs(testDeviceKey(t, 1)), "the first peer stays")
}

// The same for a device that is added while the server runs, which on some
// backends reaches the manager within the call that stores it.
func TestANewDeviceWaitsForItsRules(t *testing.T) {
	delay := resyncRetryDelay
	resyncRetryDelay = 20 * time.Millisecond
	t.Cleanup(func() { resyncRetryDelay = delay })

	failing := &switchable{}
	manager, wg, _ := firewallOrderManager(t, failing)
	require.NoError(t, manager.StartSync(t.Context(), false, false, time.Hour))
	require.Equal(t, 1, wg.addCount())

	failing.set(true)
	_, err := manager.AddDevice(testIdentity("alice"), "phone", testDeviceKey(t, 2), "", false, "", "")
	require.NoError(t, err)
	time.Sleep(5 * resyncRetryDelay)
	assert.Equal(t, 1, wg.addCount(), "the new device waits for its rules")

	failing.set(false)
	require.Eventually(t, func() bool { return wg.addCount() == 2 }, 5*time.Second, 10*time.Millisecond, "and gets its peer with them")
}

// However many syncs fail, one retry waits. With one for each of them, every
// reminder of the storage would add another for as long as the cause lasts.
func TestFailedSyncsShareOneRetry(t *testing.T) {
	delay := resyncRetryDelay
	resyncRetryDelay = 100 * time.Millisecond
	t.Cleanup(func() { resyncRetryDelay = delay })

	s := storage.NewMemoryStorage()
	require.NoError(t, s.Open())
	require.NoError(t, s.SaveUser(&storage.User{Subject: "alice", Policies: "contractors"}))
	require.NoError(t, s.Save(&storage.Device{Owner: "alice", Name: "laptop", PublicKey: testDeviceKey(t, 1), Address: "10.44.0.2/32"}))

	var attempts atomic.Int64
	wg := &countingInterface{WireGuardInterface: wgembed.NewNoOpInterface(), peers: map[string]wgtypes.Peer{}}
	manager := New(wg, s, "10.44.0.0/24", "", WithFirewallSync(func(FirewallState) error {
		attempts.Add(1)
		return errors.New("the rules could not be loaded")
	}))
	require.NoError(t, manager.StartSync(t.Context(), false, false, time.Hour))

	const triggers = 20
	for range triggers {
		manager.Resync()
		time.Sleep(resyncRetryDelay / 20)
	}
	before := attempts.Load()
	time.Sleep(10 * resyncRetryDelay)
	// about ten; twenty chains would make two hundred
	assert.LessOrEqual(t, attempts.Load()-before, int64(15))
	assert.Positive(t, attempts.Load()-before, "and it goes on trying")
}

// toldState keeps what the firewall was told last.
type toldState struct {
	mu    sync.Mutex
	state FirewallState
}

func (l *toldState) set(state FirewallState) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.state = state
	return nil
}

func (l *toldState) routed() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string{}, l.state.Routed...)
}

// routingManager is a running manager with one device that has a network of
// each family behind it, and what its firewall was told last.
func routingManager(t *testing.T, device *storage.Device) (*DeviceManager, *toldState) {
	t.Helper()
	withHostNetworks(t, "192.0.2.0/24")

	s := storage.NewMemoryStorage()
	require.NoError(t, s.Open())
	device.Owner, device.Name, device.PublicKey = "alice", "site", testDeviceKey(t, 1)
	device.Address = "10.44.0.2/32, fd48:4c4:7aa9::2/128"
	device.Routes = "192.168.5.0/24, 2001:db8:5::/48"
	device.CreatedAt = time.Now()
	require.NoError(t, s.Save(device))

	told := &toldState{}
	wg := &countingInterface{WireGuardInterface: wgembed.NewNoOpInterface(), peers: map[string]wgtypes.Peer{}}
	manager := New(wg, s, "10.44.0.0/24", "fd48:4c4:7aa9::/64", WithFirewallSync(told.set))

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	require.NoError(t, manager.StartSync(ctx, false, false, time.Hour))
	require.Equal(t, []string{"192.168.5.0/24", "2001:db8:5::/48"}, told.routed(), "the networks behind the device are routed while it may connect")
	return manager, told
}

// The rules accept the networks behind the devices as destinations for the
// clients. When a device is blocked, its peer goes and with it the route into
// the tunnel - the rules have to follow, in both families: otherwise they
// let the clients through to wherever the host sends those addresses now,
// its default route included.
func TestBlockedDeviceLosesItsRoutedNetworksInTheFirewall(t *testing.T) {
	manager, told := routingManager(t, &storage.Device{})

	disabled := true
	_, err := manager.SetDeviceAccess("alice", "site", AccessChange{Disabled: &disabled})
	require.NoError(t, err)
	require.Eventually(t, func() bool { return len(told.routed()) == 0 }, 5*time.Second, 10*time.Millisecond,
		"the firewall still routes %v for a blocked device", told.routed())

	// and they come back with the device
	disabled = false
	_, err = manager.SetDeviceAccess("alice", "site", AccessChange{Disabled: &disabled})
	require.NoError(t, err)
	require.Eventually(t, func() bool { return len(told.routed()) == 2 }, 5*time.Second, 10*time.Millisecond)
}

// The same when the access runs out. Nothing is written when a date passes,
// so no storage event asks for the rules: the pass that removes the peer has
// to.
func TestExpiredDeviceLosesItsRoutedNetworksInTheFirewall(t *testing.T) {
	expires := time.Now().Add(150 * time.Millisecond)
	manager, told := routingManager(t, &storage.Device{ExpiresAt: &expires})

	// the pass that runs once a minute
	time.Sleep(200 * time.Millisecond)
	removeBlockedPeers(context.Background(), manager)
	require.Eventually(t, func() bool { return len(told.routed()) == 0 }, 5*time.Second, 10*time.Millisecond,
		"the firewall still routes %v for an expired device", told.routed())
}
