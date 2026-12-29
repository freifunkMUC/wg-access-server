package devices

import (
	"context"
	"errors"
	"sync"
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
	interval := firewallRetryInterval
	firewallRetryInterval = 20 * time.Millisecond
	t.Cleanup(func() { firewallRetryInterval = interval })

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
