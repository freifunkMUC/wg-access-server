package authconfig

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/sessions"
	"golang.org/x/crypto/bcrypt"

	"github.com/freifunkMUC/wg-access-server/internal/authnz/authruntime"
)

// storedPasswords is what the server hands the providers: a user's own
// password and the configured entry it was set against.
type storedPasswords map[string][2]string

func (s storedPasswords) UserPassword(subject string) (string, string, error) {
	entry := s[subject]
	return entry[0], entry[1], nil
}

func runtimeWith(passwords storedPasswords) *authruntime.ProviderRuntime {
	runtime := authruntime.NewProviderRuntime(nil, nil)
	runtime.UsePasswords(passwords)
	return runtime
}

func bcryptOf(t *testing.T, password string) string {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(hash)
}

// The password a user set for themselves is their password - the configured
// one stops working, or changing it would change nothing.
func TestAPasswordTheUserSetReplacesTheConfiguredOne(t *testing.T) {
	configured := testHash(t, testPassword)
	users := []string{"alice:" + configured}
	runtime := runtimeWith(storedPasswords{"alice": {bcryptOf(t, "what-alice-chose"), configured}})

	if !checkCreds(users, "alice", "what-alice-chose", runtime) {
		t.Error("the password the user set does not work")
	}
	if checkCreds(users, "alice", testPassword, runtime) {
		t.Error("the configured password still works after the user set their own")
	}
	if checkCreds(users, "alice", "neither of them", runtime) {
		t.Error("a wrong password works")
	}
}

// An admin editing the config file takes a stored password back, otherwise a
// password handed out once could never be revoked.
func TestAChangedConfigEntryBeatsTheStoredPassword(t *testing.T) {
	// the entry the password was set against is not the entry now
	stored := storedPasswords{"alice": {bcryptOf(t, "what-alice-chose"), testHash(t, "the-old-configured-one")}}
	users := []string{"alice:" + testHash(t, testPassword)}
	runtime := runtimeWith(stored)

	if checkCreds(users, "alice", "what-alice-chose", runtime) {
		t.Error("the stored password outlived the config entry it was set against")
	}
	if !checkCreds(users, "alice", testPassword, runtime) {
		t.Error("the configured password does not work")
	}
}

// The configuration decides who may sign in at all. A stored password for
// somebody it does not list must not let them in.
func TestAStoredPasswordDoesNotCreateAnAccount(t *testing.T) {
	runtime := runtimeWith(storedPasswords{"mallory": {bcryptOf(t, "let-me-in"), "whatever"}})
	users := []string{"alice:" + testHash(t, testPassword)}

	if checkCreds(users, "mallory", "let-me-in", runtime) {
		t.Error("a stored password let somebody in that the configuration does not list")
	}
}

// Without a store - no storage, nobody has set anything - the configured
// entry is what counts, as it did before any of this.
func TestWithoutAStoreTheConfigurationDecides(t *testing.T) {
	users := []string{"alice:" + testHash(t, testPassword)}

	for _, runtime := range []*authruntime.ProviderRuntime{nil, authruntime.NewProviderRuntime(nil, nil)} {
		if !checkCreds(users, "alice", testPassword, runtime) {
			t.Error("the configured password does not work")
		}
		if checkCreds(users, "alice", "wrong", runtime) {
			t.Error("a wrong password works")
		}
	}
}

// ConfiguredEntry is what the password change looks the user up with. It has
// to find them wherever they are configured, and nowhere else.
func TestConfiguredEntry(t *testing.T) {
	alice := testHash(t, testPassword)
	bob := testHash(t, "bobs-password")
	config := AuthConfig{
		ProviderConfig: ProviderConfig{Simple: &SimpleAuthConfig{Users: []string{"alice:" + alice}}},
		Multiple: map[string]*ProviderConfig{
			"other": {Basic: &BasicAuthConfig{Users: []string{"bob:" + bob}}},
		},
	}

	if entry, ok := config.ConfiguredEntry("alice"); !ok || entry != alice {
		t.Errorf("alice: (%q, %v), want her entry", entry, ok)
	}
	if entry, ok := config.ConfiguredEntry("bob"); !ok || entry != bob {
		t.Errorf("bob: (%q, %v), want his entry", entry, ok)
	}
	if _, ok := config.ConfiguredEntry("carol"); ok {
		t.Error("somebody the configuration does not list was found")
	}
	if count := config.ConfiguredEntries(); count != 2 {
		t.Errorf("ConfiguredEntries() = %d, want 2", count)
	}
}

func TestHasPassword(t *testing.T) {
	for provider, want := range map[string]bool{
		SimpleAuthProvider: true,
		BasicAuthProvider:  true,
		"oidc":             false,
		"gitlab":           false,
		"":                 false,
	} {
		if got := HasPassword(provider); got != want {
			t.Errorf("HasPassword(%q) = %v, want %v", provider, got, want)
		}
	}
}

// An entry the server hashes itself, the admin's, is another string at every
// start and on every replica. The stored password belongs to the configured
// password then, not to one of its hashes.
func TestAStoredPasswordOutlivesANewHashOfTheSameConfiguredPassword(t *testing.T) {
	earlier := testHash(t, "the-configured-one")
	now := testHash(t, "the-configured-one")
	RememberGeneratedEntry(now, "the-configured-one")
	users := []string{"admin:" + now}
	runtime := runtimeWith(storedPasswords{"admin": {bcryptOf(t, "what-the-admin-chose"), earlier}})

	// twice: the second answer is a remembered one
	for range 2 {
		if !checkCreds(users, "admin", "what-the-admin-chose", runtime) {
			t.Error("the password the admin set does not work after a restart")
		}
		if checkCreds(users, "admin", "the-configured-one", runtime) {
			t.Error("the configured password works again after a restart")
		}
	}

	// another configured password is a changed entry, as it always was
	changed := testHash(t, "a-new-configured-one")
	RememberGeneratedEntry(changed, "a-new-configured-one")
	users = []string{"admin:" + changed}
	if checkCreds(users, "admin", "what-the-admin-chose", runtime) {
		t.Error("the stored password outlived a changed admin password")
	}
	if !checkCreds(users, "admin", "a-new-configured-one", runtime) {
		t.Error("the new configured password does not work")
	}

	// and an entry from the config file is still compared as written
	written := testHash(t, "the-configured-one")
	if checkCreds([]string{"admin:" + written}, "admin", "what-the-admin-chose", runtime) {
		t.Error("a stored password survived an entry that an admin rewrote")
	}
}

// unreadablePasswords is a storage that does not answer.
type unreadablePasswords struct{}

func (unreadablePasswords) UserPassword(string) (string, string, error) {
	return "", "", errors.New("database unreachable")
}

// A storage that cannot be read is not a user without a password of their
// own. Taking it for one let the configured password in again - the one the
// user replaced - for as long as the failure lasted.
func TestAnUnreadableStoredPasswordDoesNotBringTheConfiguredOneBack(t *testing.T) {
	users := []string{"alice:" + testHash(t, testPassword)}
	runtime := runtimeWith(nil)
	runtime.UsePasswords(unreadablePasswords{})

	if checkCreds(users, "alice", testPassword, runtime) {
		t.Error("the configured password signs in while the stored one cannot be read")
	}
	if mark := passwordMark(runtime, "alice"); mark != "" {
		t.Errorf("an unreadable password has the mark %q, want none", mark)
	}

	// and a sign-in whose second look fails does not stand either
	runtime = authruntime.NewProviderRuntime(sessions.NewCookieStore([]byte("0123456789abcdef0123456789abcdef")), testSessions())
	runtime.UsePasswords(unreadablePasswords{})
	session := sessionFor("alice")
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, postURL, nil)
	if !passwordChangedSince(recorder, request, runtime, session, "") {
		t.Error("a sign-in stands although the password could not be read again")
	}
}
