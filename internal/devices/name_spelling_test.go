package devices

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/freifunkMUC/wg-embed/pkg/wgembed"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/freifunkMUC/wg-access-server/internal/storage"
)

// foldingNames is a storage that finds a device whatever the case of the name
// it is asked for and saves over the one it finds - what MySQL and MariaDB do
// with the collation their columns get by default.
type foldingNames struct {
	storage.Storage
}

func (f *foldingNames) find(owner string, name string) *storage.Device {
	devices, _ := f.List(owner)
	for _, device := range devices {
		if strings.EqualFold(device.Name, name) {
			return device
		}
	}
	return nil
}

func (f *foldingNames) Get(owner string, name string) (*storage.Device, error) {
	if device := f.find(owner, name); device != nil {
		return device, nil
	}
	return nil, storage.ErrDeviceNotFound
}

func (f *foldingNames) Save(device *storage.Device) error {
	if existing := f.find(device.Owner, device.Name); existing != nil && existing.Name != device.Name {
		if err := f.Delete(existing); err != nil {
			return err
		}
	}
	return f.Storage.Save(device)
}

// A name that differs from an existing one only in a way the storage does not
// tell apart is taken. Saved, it replaced the device that had the name: the
// block an admin put on it was gone, with its expiry and its routes, and the
// row carried a new key.
func TestADeviceNameTheStorageTakesForAnExistingOneIsTaken(t *testing.T) {
	backends := map[string]func(t *testing.T) storage.Storage{
		"a storage that ignores case": func(*testing.T) storage.Storage {
			return &foldingNames{Storage: storage.NewMemoryStorage()}
		},
	}
	if uri := os.Getenv("WG_TEST_MYSQL_URI"); uri != "" {
		backends["mysql"] = func(t *testing.T) storage.Storage { return openStorage(t, ownDatabase(t, "mysql", uri)) }
	}

	for name, open := range backends {
		t.Run(name, func(t *testing.T) {
			s := open(t)
			manager := New(wgembed.NewNoOpInterface(), s, "10.91.0.0/16", "")
			owner := "name-spelling-test"
			_, _ = s.DeleteForOwner(owner)
			t.Cleanup(func() { _, _ = s.DeleteForOwner(owner) })

			key := func() string {
				k, err := wgtypes.GeneratePrivateKey()
				require.NoError(t, err)
				return k.PublicKey().String()
			}
			first := key()
			_, err := manager.AddDevice(testIdentity(owner), "nas", first, "", false, "", "")
			require.NoError(t, err)
			blocked := true
			_, err = manager.SetDeviceAccess(owner, "nas", AccessChange{Disabled: &blocked})
			require.NoError(t, err)

			_, err = manager.AddDevice(testIdentity(owner), "NAS", key(), "", false, "", "")
			var validation *ValidationError
			require.True(t, errors.As(err, &validation), "adding \"NAS\" beside \"nas\": %v, want it refused as taken", err)

			devices, err := s.List(owner)
			require.NoError(t, err)
			require.Len(t, devices, 1)
			assert.Equal(t, "nas", devices[0].Name)
			assert.Equal(t, first, devices[0].PublicKey, "the device was replaced")
			assert.True(t, devices[0].Disabled, "the block of the device is gone")

			// another device cannot be renamed onto it either ...
			_, err = manager.AddDevice(testIdentity(owner), "phone", key(), "", false, "", "")
			require.NoError(t, err)
			_, err = manager.RenameDevice(owner, "phone", "Nas")
			require.True(t, errors.As(err, &validation), "renaming another device to \"Nas\": %v, want it refused as taken", err)

			// ... while a device may change the spelling of its own name
			renamed, err := manager.RenameDevice(owner, "nas", "NAS")
			require.NoError(t, err)
			assert.Equal(t, "NAS", renamed.Name)
		})
	}
}
