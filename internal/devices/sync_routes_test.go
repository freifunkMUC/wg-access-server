package devices

import (
	"errors"
	"testing"

	"github.com/freifunkMUC/wg-embed/pkg/wgembed"
	"github.com/stretchr/testify/require"

	"github.com/freifunkMUC/wg-access-server/internal/storage"
)

type routingInterface struct {
	wgembed.WireGuardInterface
	synced int
	err    error
}

func (r *routingInterface) SyncRoutes() error {
	r.synced++
	return r.err
}

// TestSyncRepairsTheRoutes: with every peer in place a sync adds none, so the
// routes the kernel dropped would stay away without being asked for.
func TestSyncRepairsTheRoutes(t *testing.T) {
	s := storage.NewMemoryStorage()
	require.NoError(t, s.Open())
	defer func() { _ = s.Close() }()

	wg := &routingInterface{WireGuardInterface: wgembed.NewNoOpInterface()}
	manager := New(wg, s, "10.44.0.0/24", "")

	require.NoError(t, manager.sync())
	require.Equal(t, 1, wg.synced)

	// a network that cannot be routed is logged and does not fail the sync
	wg.err = errors.New("no route")
	require.NoError(t, manager.sync())
	require.Equal(t, 2, wg.synced)
}
