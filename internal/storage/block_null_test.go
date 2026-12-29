package storage

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A replica of a version that did not know the column yet writes a device
// without saying whether it is disabled, and the database stores NULL. Such a
// device reads as "not disabled", so taking the access of its owner away has
// to block it like any other.
func TestBlockForOwnerBlocksADeviceWithoutAStoredState(t *testing.T) {
	backends := map[string]string{
		"sqlite3":  "sqlite3://" + filepath.Join(t.TempDir(), "null.db"),
		"postgres": os.Getenv("WG_TEST_POSTGRES_URI"),
		"mysql":    os.Getenv("WG_TEST_MYSQL_URI"),
	}

	for name, uri := range backends {
		if uri == "" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			backend, err := NewStorage(uri)
			if err != nil {
				t.Fatal(err)
			}
			if err := backend.Open(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = backend.Close() })
			s := backend.(*SQLStorage)

			owner := "block-null-" + name
			_, _ = s.DeleteForOwner(owner)
			t.Cleanup(func() { _, _ = s.DeleteForOwner(owner) })

			at := time.Now().UTC().Truncate(time.Second)
			for _, device := range []*Device{
				{Owner: owner, Name: "old", PublicKey: testKey(owner + "-old"), Address: "10.45.0.2/32", CreatedAt: at},
				{Owner: owner, Name: "new", PublicKey: testKey(owner + "-new"), Address: "10.45.0.3/32", CreatedAt: at},
			} {
				if err := s.Save(device); err != nil {
					t.Fatal(err)
				}
			}
			// what the old replica left behind
			if err := s.db.Exec("UPDATE devices SET disabled = NULL WHERE owner = ? AND name = ?", owner, "old").Error; err != nil {
				t.Skipf("the column takes no NULL here: %v", err)
			}

			before, err := s.Get(owner, "old")
			if err != nil {
				t.Fatalf("a device without a stored state cannot be read: %v", err)
			}
			if before.Disabled {
				t.Fatal("a device without a stored state reads as disabled")
			}

			blocked, err := s.BlockForOwner(owner)
			if err != nil {
				t.Fatal(err)
			}
			if len(blocked) != 2 {
				t.Errorf("%d devices were blocked, want both", len(blocked))
			}
			devices, err := s.List(owner)
			if err != nil {
				t.Fatal(err)
			}
			for _, device := range devices {
				if !device.Disabled {
					t.Errorf("the device %q of a user without access is not blocked", device.Name)
				}
			}
		})
	}
}
