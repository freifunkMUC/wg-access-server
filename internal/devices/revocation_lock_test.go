package devices

import (
	"errors"
	"fmt"
	"os"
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

// holdAllocationLock takes the allocation lock of s and returns what gives it
// back. It returns once the lock is held.
func holdAllocationLock(t *testing.T, s storage.Storage) (release func()) {
	t.Helper()
	held := make(chan struct{})
	free := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.WithAllocationLock(func() error {
			close(held)
			<-free
			return nil
		})
	}()
	<-held
	return func() {
		close(free)
		<-done
	}
}

// Adding and renaming a device hold the allocation lock. Taking every device
// of somebody away has to wait for it: done beside it, a rename moves a device
// out from under the block, and a request to add one that was already waiting
// saves a device after the admin was told that none is left.
func TestTakingDevicesAwayWaitsForTheAllocationLock(t *testing.T) {
	blocked := true
	for name, act := range map[string]func(m *DeviceManager) error{
		"block every device":  func(m *DeviceManager) error { _, err := m.BlockDevicesForUser("alice"); return err },
		"delete every device": func(m *DeviceManager) error { return m.DeleteDevicesForUser("alice") },
		"block one device": func(m *DeviceManager) error {
			_, err := m.SetDeviceAccess("alice", "laptop", AccessChange{Disabled: &blocked})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := storage.NewMemoryStorage()
			m := New(wgembed.NewNoOpInterface(), s, "10.44.0.0/24", "")
			_, err := m.AddDevice(testIdentity("alice"), "laptop", testPublicKey(1), "", false, "", "")
			require.NoError(t, err)

			release := holdAllocationLock(t, s)
			var finished atomic.Bool
			done := make(chan error, 1)
			go func() {
				err := act(m)
				finished.Store(true)
				done <- err
			}()

			time.Sleep(100 * time.Millisecond)
			assert.False(t, finished.Load(), "it did not wait for the allocation lock")

			release()
			select {
			case err := <-done:
				require.NoError(t, err)
			case <-time.After(5 * time.Second):
				t.Fatal("it never finished after the lock was free")
			}
		})
	}
}

// What AddDeviceChecked asks is asked under the lock, and a refusal saves
// nothing.
func TestAddDeviceCheckedAsksUnderTheLockAndRefuses(t *testing.T) {
	s := storage.NewMemoryStorage()
	m := New(wgembed.NewNoOpInterface(), s, "10.44.0.0/24", "")

	refused := errors.New("no longer signed in")
	asked := make(chan struct{})
	answer := make(chan error)
	added := make(chan error, 1)
	go func() {
		_, err := m.AddDeviceChecked(func() error {
			close(asked)
			return <-answer
		}, testIdentity("alice"), "laptop", testPublicKey(1), "", false, "", "")
		added <- err
	}()
	<-asked

	// while the question is open the devices cannot be taken away beside it
	assert.False(t, returnsWithin(t, 100*time.Millisecond, func() { _ = m.DeleteDevicesForUser("alice") }),
		"the devices were deleted while a device was being added")

	answer <- refused
	require.ErrorIs(t, <-added, refused)

	devices, err := s.List("alice")
	require.NoError(t, err)
	assert.Empty(t, devices, "a refused request saved a device")
}

// Lifting a block asks as well: an admin whose own access was just taken away
// must not be able to give it back to themselves with a request sent before.
func TestSetDeviceAccessAsksBeforeItWrites(t *testing.T) {
	s := storage.NewMemoryStorage()
	m := New(wgembed.NewNoOpInterface(), s, "10.44.0.0/24", "")
	_, err := m.AddDevice(testIdentity("alice"), "laptop", testPublicKey(1), "", false, "", "")
	require.NoError(t, err)
	_, err = m.BlockDevicesForUser("alice")
	require.NoError(t, err)
	require.NoError(t, m.DisableUser("alice"))

	refused := errors.New("no longer signed in")
	allowed := false
	_, err = m.SetDeviceAccess("alice", "laptop", AccessChange{Disabled: &allowed, StillAllowed: func() error { return refused }})
	require.ErrorIs(t, err, refused)

	device, err := s.Get("alice", "laptop")
	require.NoError(t, err)
	assert.True(t, device.Disabled, "the block was lifted by a refused request")
	user, err := s.GetUser("alice")
	require.NoError(t, err)
	assert.True(t, user.Disabled, "the user may sign in again after a refused request")
}

// Renames in a loop while every device of the user is blocked or deleted, on
// the backends where statements of two connections really interleave. Whatever
// the admin was told worked has to have worked for every device.
//
// Needs a real server: WG_TEST_POSTGRES_URI and/or WG_TEST_MYSQL_URI.
func TestRenamingDoesNotOutrunTakingDevicesAway(t *testing.T) {
	for backend, env := range map[string]string{"postgres": "WG_TEST_POSTGRES_URI", "mysql": "WG_TEST_MYSQL_URI"} {
		t.Run(backend, func(t *testing.T) {
			uri := os.Getenv(env)
			if uri == "" {
				t.Skip(env + " not set")
			}
			s := openStorage(t, ownDatabase(t, backend, uri))
			m := New(wgembed.NewNoOpInterface(), s, "10.89.0.0/16", "")

			for _, action := range []string{"block", "delete"} {
				for round := 0; round < 8; round++ {
					owner := fmt.Sprintf("rename-race-test-%s-%d-%d", action, round, time.Now().UnixNano())
					t.Cleanup(func() { _, _ = s.DeleteForOwner(owner) })

					const count = 6
					for i := 0; i < count; i++ {
						key, err := wgtypes.GeneratePrivateKey()
						require.NoError(t, err)
						_, err = m.AddDevice(testIdentity(owner), fmt.Sprintf("device-%d-a", i), key.PublicKey().String(), "", false, "", "")
						require.NoError(t, err)
					}

					var stop atomic.Bool
					var renames sync.WaitGroup
					for i := 0; i < count; i++ {
						renames.Add(1)
						go func(i int) {
							defer renames.Done()
							from, to := fmt.Sprintf("device-%d-a", i), fmt.Sprintf("device-%d-b", i)
							for !stop.Load() {
								if _, err := m.RenameDevice(owner, from, to); err == nil {
									from, to = to, from
								}
							}
						}(i)
					}

					time.Sleep(20 * time.Millisecond)
					var err error
					if action == "block" {
						_, err = m.BlockDevicesForUser(owner)
					} else {
						err = m.DeleteDevicesForUser(owner)
					}
					stop.Store(true)
					renames.Wait()
					require.NoError(t, err)

					left, err := s.List(owner)
					require.NoError(t, err)
					for _, device := range left {
						require.True(t, device.Disabled, "device %q can still connect after its owner's devices were taken away (%s, round %d)", device.Name, action, round)
					}
					if action == "delete" {
						require.Empty(t, left, "devices are left after they were deleted (round %d)", round)
					}
				}
			}
		})
	}
}
