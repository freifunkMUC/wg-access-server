package devices

import (
	"context"
	"testing"
	"time"

	"github.com/freifunkMUC/wg-embed/pkg/wgembed"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/freifunkMUC/wg-access-server/internal/storage"
)

// afterKeys is a storage that lets a test act right after the new keys of a
// device are stored, which is where a delete can cross a key rotation.
type afterKeys struct {
	storage.Storage
	then func()
}

func (a *afterKeys) SetKeys(device *storage.Device, publicKey string, presharedKey string) (*storage.Device, error) {
	changed, err := a.Storage.SetKeys(device, publicKey, presharedKey)
	if a.then != nil {
		a.then()
	}
	return changed, err
}

// Rotating a key adds the peer of the new key itself, from the device as it
// read it. A delete that is done by then - stored, announced and synced - used
// to be undone on the interface: the peer of a device that no longer exists
// stayed until something else changed.
func TestRotatingAKeyDoesNotBringADeletedDeviceBack(t *testing.T) {
	memory := storage.NewMemoryStorage()
	s := &afterKeys{Storage: memory}
	wg := &recordingInterface{WireGuardInterface: wgembed.NewNoOpInterface(), peers: map[string]bool{}}
	manager := New(wg, s, "10.44.0.0/24", "")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	require.NoError(t, manager.StartSync(ctx, false, false, 0))

	previous, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	next, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	_, err = manager.AddDevice(testIdentity("alice"), "laptop", previous.PublicKey().String(), "", false, "", "")
	require.NoError(t, err)

	peers := func() int {
		list, err := wg.ListPeers()
		require.NoError(t, err)
		return len(list)
	}

	s.then = func() {
		// the device is deleted, and everything that follows from it is over
		// before the rotation goes on
		require.NoError(t, manager.DeleteDevice("alice", "laptop"))
		require.Eventually(t, func() bool { return peers() == 0 }, 5*time.Second, 10*time.Millisecond)
		time.Sleep(100 * time.Millisecond)
	}
	_, err = manager.RotateDeviceKey("alice", "laptop", next.PublicKey().String(), "")
	require.NoError(t, err)

	require.Eventually(t, func() bool { return peers() == 0 }, 5*time.Second, 10*time.Millisecond,
		"the device is gone, but its new key still has a peer")
}
