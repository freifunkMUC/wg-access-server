package devices

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/freifunkMUC/wg-embed/pkg/wgembed"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/freifunkMUC/wg-access-server/internal/storage"
)

// awayOnce is a storage whose next listing of the devices fails, like a
// database that cannot be reached for a moment.
type awayOnce struct {
	storage.Storage
	away atomic.Bool
}

func (a *awayOnce) List(owner string) ([]*storage.Device, error) {
	if a.away.CompareAndSwap(true, false) {
		return nil, errors.New("the database is away")
	}
	return a.Storage.List(owner)
}

// A sync that fails is tried again. Nothing announces a change twice, so
// without the retry a peer that should have gone stays until something else
// changes - which, for the key of a deleted device, is access that was taken
// away and still works.
func TestAFailedSyncIsTriedAgain(t *testing.T) {
	previous := resyncRetryDelay
	resyncRetryDelay = 20 * time.Millisecond
	t.Cleanup(func() { resyncRetryDelay = previous })

	s := &awayOnce{Storage: storage.NewMemoryStorage()}
	wg := &recordingInterface{WireGuardInterface: wgembed.NewNoOpInterface(), peers: map[string]bool{}}
	manager := New(wg, s, "10.44.0.0/24", "")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	require.NoError(t, manager.StartSync(ctx, false, false, 0))

	// a peer no device stands behind, as a delete leaves it whose sync failed
	stray, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	require.NoError(t, wg.AddPeer(stray.PublicKey().String(), "", nil))

	s.away.Store(true)
	manager.Resync()

	require.Eventually(t, func() bool { return !wg.has(stray.PublicKey().String()) }, 5*time.Second, 10*time.Millisecond,
		"the sync failed once and was never tried again")
}

// MySQL has no events between replicas. What another replica deleted, or
// which key it replaced, reaches this one with the next reminder of the
// storage (storage.catchUpInterval, 30 seconds) - not never.
//
// Needs a real server: WG_TEST_MYSQL_URI. It waits for one reminder.
func TestAReplicaWithoutEventsCatchesUp(t *testing.T) {
	uri := os.Getenv("WG_TEST_MYSQL_URI")
	if uri == "" {
		t.Skip("WG_TEST_MYSQL_URI not set")
	}
	uri = ownDatabase(t, "mysql", uri)

	replica := func() (*DeviceManager, *recordingInterface, storage.Storage) {
		s := openStorage(t, uri)
		wg := &recordingInterface{WireGuardInterface: wgembed.NewNoOpInterface(), peers: map[string]bool{}}
		manager := New(wg, s, "10.90.0.0/16", "")
		require.NoError(t, manager.StartSync(t.Context(), false, false, 0))
		return manager, wg, s
	}
	here, _, s := replica()
	_, there, _ := replica()

	owner := fmt.Sprintf("catch-up-test-%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = s.DeleteForOwner(owner) })

	key := func() string {
		k, err := wgtypes.GeneratePrivateKey()
		require.NoError(t, err)
		return k.PublicKey().String()
	}
	first, second, replaced := key(), key(), key()
	_, err := here.AddDevice(testIdentity(owner), "laptop", first, "", false, "", "")
	require.NoError(t, err)
	_, err = here.AddDevice(testIdentity(owner), "phone", second, "", false, "", "")
	require.NoError(t, err)

	const patience = 45 * time.Second
	require.Eventually(t, func() bool { return there.has(first) && there.has(second) }, patience, 200*time.Millisecond,
		"the other replica never learned about the new devices")

	_, err = here.RotateDeviceKey(owner, "laptop", replaced, "")
	require.NoError(t, err)
	require.NoError(t, here.DeleteDevice(owner, "phone"))

	require.Eventually(t, func() bool { return !there.has(first) && !there.has(second) && there.has(replaced) }, patience, 200*time.Millisecond,
		"the other replica still lets the replaced key or the deleted device in")
}
