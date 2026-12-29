package storage

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// Events can be missed - MySQL has none between replicas at all - so an SQL
// backend also says now and then that everything should be read again, to
// whoever asked to hear about missed changes. It stops when it is closed.
func TestSQLStorageRemindsOfChangesThatMayHaveBeenMissed(t *testing.T) {
	previous := catchUpInterval
	catchUpInterval = 20 * time.Millisecond
	t.Cleanup(func() { catchUpInterval = previous })

	backends := map[string]string{
		"sqlite3":  "sqlite3://" + filepath.Join(t.TempDir(), "periodic.db"),
		"postgres": freshPostgres(t),
		"mysql":    os.Getenv("WG_TEST_MYSQL_URI"),
	}

	for name, uri := range backends {
		if uri == "" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			s, err := NewStorage(uri)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Open(); err != nil {
				t.Fatal(err)
			}
			closed := false
			t.Cleanup(func() {
				if !closed {
					_ = s.Close()
				}
			})

			var reminded atomic.Int64
			s.OnReconnect(func() { reminded.Add(1) })

			deadline := time.Now().Add(5 * time.Second)
			for reminded.Load() < 3 {
				if time.Now().After(deadline) {
					t.Fatalf("reminded %d time(s) in 5s, want one every %s", reminded.Load(), catchUpInterval)
				}
				time.Sleep(5 * time.Millisecond)
			}

			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			closed = true
			time.Sleep(50 * time.Millisecond)
			after := reminded.Load()
			time.Sleep(100 * time.Millisecond)
			if reminded.Load() != after {
				t.Error("still reminding after the storage was closed")
			}
		})
	}
}
