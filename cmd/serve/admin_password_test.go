package serve

import (
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"

	"github.com/freifunkMUC/wg-access-server/internal/authnz/authconfig"
	"github.com/freifunkMUC/wg-access-server/internal/storage"
	"github.com/freifunkMUC/wg-access-server/internal/users"
)

// startWith reads the configuration as a start of the server does, and
// returns the passwords as the server wires them over this storage.
func startWith(t *testing.T, adminPassword string, store storage.Storage) (*users.Passwords, string) {
	t.Helper()
	cmd := adminConfig(t, nil)
	cmd.AppConfig.AdminPassword = adminPassword
	conf, fataled, _ := runReadConfig(t, cmd)
	if fataled {
		t.Fatal("the configuration was refused")
	}
	entry, listed := conf.Auth.ConfiguredEntry("admin")
	if !listed {
		t.Fatal("no entry for the admin")
	}
	passwords := users.NewPasswords(store, conf.Auth.ConfiguredEntry, authconfig.PasswordMatches)
	passwords.UseSameEntry(authconfig.SameEntry)

	hook := test.NewLocal(logrus.StandardLogger())
	t.Cleanup(hook.Reset)
	noteOwnAdminPassword(conf, store)
	var noted []string
	for _, logged := range hook.AllEntries() {
		noted = append(noted, logged.Message)
	}
	return passwords, entry + "\n" + strings.Join(noted, "\n")
}

// The admin's entry is hashed anew at every start. A password the admin set
// for themselves was kept against the hash of that start, so the next one
// dropped it and the configured password signed in again.
func TestTheAdminsOwnPasswordOutlivesARestart(t *testing.T) {
	store := storage.NewMemoryStorage()
	if err := store.SaveUser(&storage.User{Subject: "admin", Provider: "simple", Name: "admin"}); err != nil {
		t.Fatal(err)
	}

	first, firstStart := startWith(t, "the-configured-one", store)
	if strings.Contains(firstStart, "password of their own") {
		t.Error("the start-up note appears before the admin set a password")
	}
	if err := first.Change("admin", "the-configured-one", "what-the-admin-chose"); err != nil {
		t.Fatal(err)
	}

	second, secondStart := startWith(t, "the-configured-one", store)
	if err := second.Verify("admin", "what-the-admin-chose"); err != nil {
		t.Errorf("after a restart the admin's own password is refused: %v", err)
	}
	if err := second.Verify("admin", "the-configured-one"); err == nil {
		t.Error("after a restart the configured password works again")
	}
	if !strings.Contains(secondStart, "password of their own") {
		t.Error("the start does not say that the admin has a password of their own")
	}
	for _, secret := range []string{"the-configured-one", "what-the-admin-chose", "$2a$"} {
		if strings.Contains(strings.SplitN(secondStart, "\n", 2)[1], secret) {
			t.Errorf("the start-up note contains %q", secret)
		}
	}

	// Changing the configured password is how it is taken back.
	third, thirdStart := startWith(t, "a-new-configured-one", store)
	if err := third.Verify("admin", "a-new-configured-one"); err != nil {
		t.Errorf("a changed admin password does not take the stored one back: %v", err)
	}
	if err := third.Verify("admin", "what-the-admin-chose"); err == nil {
		t.Error("the stored password outlived a changed admin password")
	}
	if strings.Contains(thirdStart, "password of their own") {
		t.Error("the start-up note appears although the stored password no longer counts")
	}
}
