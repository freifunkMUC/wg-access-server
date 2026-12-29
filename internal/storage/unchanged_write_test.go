package storage

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Writing what is already there is a write that worked. MySQL reports the
// rows a statement changed rather than the ones it found, so it used to be
// taken for a row that is missing: an admin applying the access a device
// already has got "no longer exists", and moving to MySQL with the migrate
// command stopped at the first user without a password of their own.
func TestWritingAnUnchangedValueIsNotAMissingRow(t *testing.T) {
	backends := map[string]string{
		"memory":   "memory://",
		"sqlite3":  "sqlite3://" + filepath.Join(t.TempDir(), "unchanged.db"),
		"postgres": os.Getenv("WG_TEST_POSTGRES_URI"),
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
			t.Cleanup(func() { _ = s.Close() })

			owner := "unchanged-write-" + name
			at := time.Now().UTC().Truncate(time.Second)
			device := &Device{Owner: owner, Name: "laptop", PublicKey: testKey(owner), Address: "10.44.0.2/32", CreatedAt: at}
			session := &Session{ID: "00000000-0000-4000-8000-" + testKey(owner)[:12], Owner: owner, Hash: "hash-" + owner, CreatedAt: at, ExpiresAt: at.Add(time.Hour), LastSeenAt: at}
			passkey := &Passkey{ID: "credential-" + owner, Owner: owner, Name: "key", Data: []byte("{}"), CreatedAt: at}
			t.Cleanup(func() {
				_, _ = s.DeleteForOwner(owner)
				_, _ = s.DeleteSessionsForOwner(owner)
				_ = s.DeleteUser(owner)
			})
			_, _ = s.DeleteForOwner(owner)
			_, _ = s.DeleteSessionsForOwner(owner)
			_ = s.DeleteUser(owner)

			for what, err := range map[string]error{
				"device":  s.Save(device),
				"user":    s.SaveUser(&User{Subject: owner, Provider: "simple", LastLogin: at}),
				"session": s.SaveSession(session),
				"passkey": s.AddPasskey(passkey),
			} {
				if err != nil {
					t.Fatalf("failed to store the %s: %v", what, err)
				}
			}

			// each of them twice: the second time nothing changes
			for round := 1; round <= 2; round++ {
				_, accessErr := s.SetAccess(device, true, nil)
				_, routesErr := s.SetRoutes(device, "192.168.5.0/24")
				_, keysErr := s.SetKeys(device, device.PublicKey, "")
				for what, err := range map[string]error{
					"access of a device":   accessErr,
					"routes of a device":   routesErr,
					"keys of a device":     keysErr,
					"password of a user":   s.SetUserPassword(owner, "", ""),
					"second factor":        s.SetUserTOTP(owner, TOTPState{}),
					"webauthn challenge":   s.SetWebauthnChallenge(owner, "", nil),
					"use of a session":     s.TouchSession(session.ID, at),
					"name of a passkey":    s.RenamePasskey(owner, passkey.ID, "key"),
					"content of a passkey": s.UpdatePasskey(passkey),
				} {
					if err != nil {
						t.Errorf("round %d, writing the %s: %v", round, what, err)
					}
				}
			}

			// and what really is not there is still reported as such
			gone := &Device{Owner: owner, Name: "no-such-device"}
			if _, err := s.SetAccess(gone, true, nil); err == nil {
				t.Error("changing the access of a device that does not exist reported no error")
			}
			if err := s.SetUserPassword(owner+"-nobody", "", ""); err == nil {
				t.Error("writing the password of a user that does not exist reported no error")
			}
			if err := s.TouchSession("00000000-0000-4000-8000-000000000000", at); err == nil {
				t.Error("touching a session that does not exist reported no error")
			}
		})
	}
}
