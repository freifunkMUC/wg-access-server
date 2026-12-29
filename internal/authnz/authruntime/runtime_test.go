package authruntime

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gorilla/sessions"

	"github.com/freifunkMUC/wg-access-server/internal/authnz/authsession"
	"github.com/freifunkMUC/wg-access-server/internal/storage"
	"github.com/freifunkMUC/wg-access-server/internal/websessions"
)

// Every provider ends up in SetSession, which is why the server learns about a
// sign-in there. A session without an identity is a provider keeping state in
// the middle of its flow - the OIDC nonce - and nobody has signed in yet.
func TestSetSessionRecordsOnlyRealSignIns(t *testing.T) {
	runtime := NewProviderRuntime(sessions.NewCookieStore([]byte("0123456789abcdef0123456789abcdef")), websessions.New(storage.NewMemoryStorage(), time.Hour))

	var recorded []string
	runtime.OnLogin(func(identity *authsession.Identity) {
		recorded = append(recorded, identity.Subject)
	})

	state := "the state of a flow in progress"
	for _, session := range []*authsession.AuthSession{
		{State: &state},
		{Identity: &authsession.Identity{Subject: "alice", Provider: "oidc"}},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/", nil)
		if err := runtime.SetSession(w, r, session); err != nil {
			t.Fatal(err)
		}
	}

	if len(recorded) != 1 || recorded[0] != "alice" {
		t.Errorf("recorded %v, want alice once", recorded)
	}
}

// Nothing may depend on somebody having registered interest in sign-ins.
func TestSetSessionWithoutARecorder(t *testing.T) {
	runtime := NewProviderRuntime(sessions.NewCookieStore([]byte("0123456789abcdef0123456789abcdef")), websessions.New(storage.NewMemoryStorage(), time.Hour))
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)

	if err := runtime.SetSession(w, r, &authsession.AuthSession{
		Identity: &authsession.Identity{Subject: "alice"},
	}); err != nil {
		t.Fatal(err)
	}
}

// A refused sign-in is not a sign-in: no session, and nothing recorded.
func TestSetSessionRefused(t *testing.T) {
	runtime := NewProviderRuntime(sessions.NewCookieStore([]byte("0123456789abcdef0123456789abcdef")), websessions.New(storage.NewMemoryStorage(), time.Hour))

	recorded := 0
	runtime.OnLogin(func(*authsession.Identity) { recorded++ })
	runtime.OnLoginCheck(func(identity *authsession.Identity) error {
		if identity.Subject == "alice" {
			return &RefusedError{Reason: "not here"}
		}
		return nil
	})

	w := httptest.NewRecorder()
	err := runtime.SetSession(w, httptest.NewRequest("GET", "/", nil), &authsession.AuthSession{
		Identity: &authsession.Identity{Subject: "alice", Provider: "oidc"},
	})
	var refused *RefusedError
	if !errors.As(err, &refused) {
		t.Fatalf("SetSession = %v, want the refusal", err)
	}
	if recorded != 0 {
		t.Error("a refused sign-in was recorded")
	}
	if cookies := w.Result().Cookies(); len(cookies) != 0 {
		t.Errorf("a refused sign-in set cookies: %v", cookies)
	}

	// the state of a flow in progress is nobody signing in, and not checked
	state := "the state of a flow in progress"
	if err := runtime.SetSession(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil), &authsession.AuthSession{State: &state}); err != nil {
		t.Errorf("SetSession of a flow in progress = %v", err)
	}
}

// Revoking somebody's access marks them and then ends their sessions. A
// sign-in that was checked just before the mark stores its session just after
// that, so the check is repeated once the session exists - and the session of
// a sign-in refused then is ended, not left for the day the block is lifted.
func TestSetSessionRefusedOnceTheSessionExists(t *testing.T) {
	s := storage.NewMemoryStorage()
	runtime := NewProviderRuntime(sessions.NewCookieStore([]byte("0123456789abcdef0123456789abcdef")), websessions.New(s, time.Hour))

	recorded := 0
	runtime.OnLogin(func(*authsession.Identity) { recorded++ })
	asked := 0
	runtime.OnLoginCheck(func(*authsession.Identity) error {
		asked++
		if asked == 1 {
			return nil
		}
		// the access was revoked between the two
		return &RefusedError{Reason: "Your access was revoked. Ask an admin."}
	})

	w := httptest.NewRecorder()
	err := runtime.SetSession(w, httptest.NewRequest("GET", "/", nil), &authsession.AuthSession{
		Identity: &authsession.Identity{Subject: "alice", Provider: "oidc"},
	})
	var refused *RefusedError
	if !errors.As(err, &refused) {
		t.Fatalf("SetSession = %v, want the refusal", err)
	}
	if recorded != 0 {
		t.Error("a refused sign-in was recorded")
	}

	left, err := s.ListSessions("alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Errorf("%d session(s) are left of a sign-in that was refused", len(left))
	}

	// whatever cookie went out is taken back by the one after it
	cookies := w.Result().Cookies()
	if len(cookies) == 0 || cookies[len(cookies)-1].MaxAge >= 0 {
		t.Errorf("the cookie of the refused sign-in is not taken back: %v", cookies)
	}
}

// What an identity provider says about somebody is theirs to choose, and it
// is stored with the session, the user and every device. A name longer than
// the column, or one with a NUL in it, made the write of the user fail - on
// MySQL and PostgreSQL - while the sign-in went on, and the access policies of
// the sign-in before stayed in force.
func TestSetSessionStoresANameAndEmailEveryBackendKeeps(t *testing.T) {
	runtime := NewProviderRuntime(sessions.NewCookieStore([]byte("0123456789abcdef0123456789abcdef")), websessions.New(storage.NewMemoryStorage(), time.Hour))

	var recorded *authsession.Identity
	runtime.OnLogin(func(identity *authsession.Identity) { recorded = identity })

	long := strings.Repeat("ä", 300)
	err := runtime.SetSession(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil), &authsession.AuthSession{
		Identity: &authsession.Identity{Subject: "alice", Provider: "oidc", Name: "Ali\x00ce " + long, Email: "alice\x00@example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if recorded == nil {
		t.Fatal("the sign-in was not recorded")
	}
	if strings.ContainsRune(recorded.Name, 0) || strings.ContainsRune(recorded.Email, 0) {
		t.Errorf("a NUL is left: name %q, email %q", recorded.Name, recorded.Email)
	}
	if length := utf8.RuneCountInString(recorded.Name); length != 255 {
		t.Errorf("the name is %d characters long, want it cut to 255", length)
	}
	if !utf8.ValidString(recorded.Name) || !strings.HasPrefix(recorded.Name, "Alice ä") {
		t.Errorf("the name was not cut at a character: %q", recorded.Name)
	}
	if recorded.Email != "alice@example.com" {
		t.Errorf("email = %q", recorded.Email)
	}
}
