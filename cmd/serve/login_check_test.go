package serve

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/freifunkMUC/wg-access-server/internal/authnz/authruntime"
	"github.com/freifunkMUC/wg-access-server/internal/authnz/authsession"
	"github.com/freifunkMUC/wg-access-server/internal/storage"
)

// A device names its owner by the subject alone, and so do the users row, the
// policies and the DNS names. Two providers that hand out the same subject
// would make two people one: whoever signs in second gets the devices of the
// first.
func TestCheckLogin(t *testing.T) {
	for _, tc := range []struct {
		name    string
		user    string // the provider of the users row, none when empty
		device  string // the provider of a device, none when empty
		legacy  bool   // a device from before devices named their provider
		signsIn string
		refused bool
	}{
		{name: "somebody new", signsIn: "keycloak"},
		{name: "the same provider again", user: "keycloak", signsIn: "keycloak"},
		{name: "another identity provider", user: "keycloak", signsIn: "azure", refused: true},
		{name: "an identity provider after the built-in sign-in", user: "simple", signsIn: "keycloak", refused: true},
		{name: "the built-in sign-in after an identity provider", user: "keycloak", signsIn: "simple", refused: true},
		// both check the users the configuration lists
		{name: "basic after simple", user: "simple", signsIn: "basic"},
		{name: "simple after basic", user: "basic", signsIn: "simple"},
		// before the users were remembered, only the devices say who it was
		{name: "a device of another provider", device: "simple", signsIn: "keycloak", refused: true},
		{name: "a device of the same provider", device: "keycloak", signsIn: "keycloak"},
		{name: "a device of the other built-in sign-in", device: "basic", signsIn: "simple"},
		{name: "a device that names no provider", legacy: true, signsIn: "keycloak"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := storage.NewMemoryStorage()
			if tc.user != "" {
				if err := s.SaveUser(&storage.User{Subject: "alice", Provider: tc.user, LastLogin: time.Now()}); err != nil {
					t.Fatal(err)
				}
			}
			if tc.device != "" || tc.legacy {
				if err := s.Save(&storage.Device{
					Owner: "alice", OwnerProvider: tc.device, Name: "laptop",
					PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", Address: "10.44.0.2/32",
				}); err != nil {
					t.Fatal(err)
				}
			}

			err := checkLogin(s)(&authsession.Identity{Subject: "alice", Provider: tc.signsIn})

			var refused *authruntime.RefusedError
			if tc.refused && !errors.As(err, &refused) {
				t.Errorf("check = %v, want the sign-in refused", err)
			}
			if !tc.refused && err != nil {
				t.Errorf("check = %v, want the sign-in let through", err)
			}
		})
	}
}

// unreadableUsers is a database that cannot say who somebody is.
type unreadableUsers struct {
	storage.Storage
}

func (unreadableUsers) GetUser(string) (*storage.User, error) {
	return nil, errors.New("connection refused")
}

// Not knowing whether the subject is somebody else's must not let the sign-in
// through.
func TestCheckLoginWithoutTheUsers(t *testing.T) {
	err := checkLogin(unreadableUsers{storage.NewMemoryStorage()})(&authsession.Identity{Subject: "alice", Provider: "keycloak"})
	if err == nil {
		t.Fatal("the sign-in went through without knowing who alice is")
	}
	var refused *authruntime.RefusedError
	if errors.As(err, &refused) {
		t.Errorf("check = %v, want a failure rather than a refusal: nobody was found to be anybody", err)
	}
}

// Revoking somebody's access ends their sessions, but the provider still
// lets them in: the sign-in has to be refused, whichever provider it is, until
// an admin lifts a block on one of their devices.
func TestCheckLoginRefusesARevokedUser(t *testing.T) {
	for _, provider := range []string{"simple", "basic", "keycloak"} {
		t.Run(provider, func(t *testing.T) {
			s := storage.NewMemoryStorage()
			if err := s.SaveUser(&storage.User{Subject: "alice", Provider: provider, LastLogin: time.Now()}); err != nil {
				t.Fatal(err)
			}
			if err := s.SetUserDisabled("alice", true); err != nil {
				t.Fatal(err)
			}

			err := checkLogin(s)(&authsession.Identity{Subject: "alice", Provider: provider})
			var refused *authruntime.RefusedError
			if !errors.As(err, &refused) {
				t.Fatalf("check = %v, want the sign-in refused", err)
			}

			if err := s.SetUserDisabled("alice", false); err != nil {
				t.Fatal(err)
			}
			if err := checkLogin(s)(&authsession.Identity{Subject: "alice", Provider: provider}); err != nil {
				t.Errorf("check = %v, want the sign-in let through once the access is back", err)
			}
		})
	}
}

// An admin can revoke somebody who never signed in. That leaves a row without
// a provider, which must not stop the devices from saying whose subject it is.
func TestCheckLoginAfterRevokingSomebodyWhoNeverSignedIn(t *testing.T) {
	s := storage.NewMemoryStorage()
	if err := s.Save(&storage.Device{
		Owner: "alice", OwnerProvider: "simple", Name: "laptop",
		PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", Address: "10.44.0.2/32",
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserDisabled("alice", true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserDisabled("alice", false); err != nil {
		t.Fatal(err)
	}

	var refused *authruntime.RefusedError
	if err := checkLogin(s)(&authsession.Identity{Subject: "alice", Provider: "keycloak"}); !errors.As(err, &refused) {
		t.Errorf("check = %v, want a sign-in by another provider refused on the strength of the device", err)
	}
}

// A session or an API token made before the revocation goes through the same
// check on every request.
func TestUserDisabled(t *testing.T) {
	s := storage.NewMemoryStorage()
	disabled := userDisabled(s)

	if revoked, err := disabled("alice"); err != nil || revoked {
		t.Fatalf("unknown user: revoked = %v, err = %v, want neither", revoked, err)
	}
	if err := s.SetUserDisabled("alice", true); err != nil {
		t.Fatal(err)
	}
	if revoked, err := disabled("alice"); err != nil || !revoked {
		t.Errorf("revoked user: revoked = %v, err = %v, want revoked", revoked, err)
	}
	if _, err := userDisabled(unreadableUsers{s})("alice"); err == nil {
		t.Error("a database that cannot be read answered, want an error so the request is refused")
	}
}

// foldingStorage finds users and devices the way MySQL and MariaDB do with
// their default collation: without regard to case.
type foldingStorage struct {
	storage.Storage
}

func (f foldingStorage) GetUser(subject string) (*storage.User, error) {
	users, err := f.Users()
	if err != nil {
		return nil, err
	}
	for _, user := range users {
		if strings.EqualFold(user.Subject, subject) {
			return user, nil
		}
	}
	return nil, storage.ErrUserNotFound
}

func (f foldingStorage) List(owner string) ([]*storage.Device, error) {
	devices, err := f.Storage.List("")
	if err != nil {
		return nil, err
	}
	var found []*storage.Device
	for _, device := range devices {
		if strings.EqualFold(device.Owner, owner) {
			found = append(found, device)
		}
	}
	return found, nil
}

// An identity provider tells "alice" from "Alice"; a database that does not
// must not make the second one the first, with her devices.
func TestCheckLoginTellsSubjectsApartThatTheDatabaseDoesNot(t *testing.T) {
	for _, tc := range []struct {
		name   string
		row    bool
		device bool
	}{
		{name: "somebody who signed in", row: true},
		{name: "somebody with only a device", device: true},
		{name: "somebody whose access was revoked before they signed in", row: true, device: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := foldingStorage{storage.NewMemoryStorage()}
			if tc.row {
				provider := "keycloak"
				if tc.device {
					provider = "" // the row names no provider, the devices have to say
				}
				if err := s.SaveUser(&storage.User{Subject: "alice", Provider: provider, LastLogin: time.Now()}); err != nil {
					t.Fatal(err)
				}
			}
			if tc.device {
				if err := s.Save(&storage.Device{
					Owner: "alice", OwnerProvider: "keycloak", Name: "laptop",
					PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", Address: "10.44.0.2/32",
				}); err != nil {
					t.Fatal(err)
				}
			}

			var refused *authruntime.RefusedError
			if err := checkLogin(s)(&authsession.Identity{Subject: "Alice", Provider: "keycloak"}); !errors.As(err, &refused) {
				t.Errorf("check = %v, want the sign-in of another subject refused", err)
			}
			if err := checkLogin(s)(&authsession.Identity{Subject: "alice", Provider: "keycloak"}); err != nil {
				t.Errorf("alice herself was refused: %v", err)
			}
		})
	}
}

// The same against a real MySQL or MariaDB, where the comparison happens.
func TestCheckLoginTellsSubjectsApartOnMySQL(t *testing.T) {
	uri := os.Getenv("WG_TEST_MYSQL_URI")
	if uri == "" {
		t.Skip("WG_TEST_MYSQL_URI is not set")
	}
	s, err := storage.NewStorage(uri)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	const subject = "login-check-alice"
	t.Cleanup(func() { _ = s.DeleteUser(subject) })
	if err := s.SaveUser(&storage.User{Subject: subject, Provider: "keycloak", LastLogin: time.Now()}); err != nil {
		t.Fatal(err)
	}

	for _, other := range []string{"LOGIN-CHECK-ALICE", "login-check-álice", "login-check-alice\u200b"} {
		var refused *authruntime.RefusedError
		if err := checkLogin(s)(&authsession.Identity{Subject: other, Provider: "keycloak"}); !errors.As(err, &refused) {
			t.Errorf("check of %q = %v, want the sign-in refused", other, err)
		}
	}
	if err := checkLogin(s)(&authsession.Identity{Subject: subject, Provider: "keycloak"}); err != nil {
		t.Errorf("the user herself was refused: %v", err)
	}
}
