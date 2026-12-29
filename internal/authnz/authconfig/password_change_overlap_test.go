package authconfig

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/gorilla/sessions"

	"github.com/freifunkMUC/wg-access-server/internal/authnz/authruntime"
	"github.com/freifunkMUC/wg-access-server/internal/websessions"
)

// changingPassword is alice's own password, which changes right after it was
// read for the n-th time: the moment a password change lands in.
type changingPassword struct {
	mu          sync.Mutex
	hash, from  string
	next        string
	changeAfter int
	reads       int
}

func (c *changingPassword) UserPassword(string) (string, string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	hash := c.hash
	if c.reads++; c.reads == c.changeAfter {
		c.hash = c.next
	}
	return hash, c.from, nil
}

func overlapRuntime(t *testing.T, changeAfter int) (*ProviderRuntime, *websessions.Manager, []string, *changingPassword) {
	t.Helper()
	configured := testHash(t, testPassword)
	stored := &changingPassword{
		hash: bcryptOf(t, "the-old-one"), from: configured,
		next: bcryptOf(t, "the-new-one"), changeAfter: changeAfter,
	}
	browserSessions := testSessions()
	runtime := authruntime.NewProviderRuntime(sessions.NewCookieStore([]byte("0123456789abcdef0123456789abcdef")), browserSessions)
	runtime.UsePasswords(stored)
	return runtime, browserSessions, []string{"alice:" + configured}, stored
}

func sessionsOf(t *testing.T, browserSessions *websessions.Manager, owner string) int {
	t.Helper()
	list, err := browserSessions.List(owner)
	if err != nil {
		t.Fatal(err)
	}
	return len(list)
}

// A password change ends the sessions that exist. A sign-in with the old
// password whose check was under way at that moment started its session
// afterwards and kept it - for whoever knew the old password.
func TestASignInOverlappingAPasswordChangeGetsNoSession(t *testing.T) {
	// The password is read for the mark and for the check; the change lands
	// right after the second read, while the old password is being hashed.
	const duringTheCheck = 2

	t.Run("simple", func(t *testing.T) {
		runtime, browserSessions, users, _ := overlapRuntime(t, duringTheCheck)
		handler := simpleAuthPostEndpoint(&SimpleAuthConfig{Users: users}, runtime, newLoginThrottle())

		response := postLogin(t, handler, "alice", "the-old-one")
		if signedIn(response) || response.Code != http.StatusForbidden {
			t.Errorf("status %d, signed in: %v; want %d and no session", response.Code, signedIn(response), http.StatusForbidden)
		}
		if got := sessionsOf(t, browserSessions, "alice"); got != 0 {
			t.Errorf("%d sessions left for the old password", got)
		}

		// afterwards the new password signs in as usual
		if response := postLogin(t, handler, "alice", "the-new-one"); !signedIn(response) {
			t.Errorf("the new password does not sign in: status %d", response.Code)
		}
	})

	t.Run("basic", func(t *testing.T) {
		runtime, browserSessions, users, _ := overlapRuntime(t, duringTheCheck)
		handler := basicAuthLogin(&BasicAuthConfig{Users: users}, runtime, newLoginThrottle())

		request := httptest.NewRequest(http.MethodGet, "/signin/0", nil)
		request.SetBasicAuth("alice", "the-old-one")
		response := httptest.NewRecorder()
		handler(response, request)
		if signedIn(response) || response.Code != http.StatusForbidden {
			t.Errorf("status %d, signed in: %v; want %d and no session", response.Code, signedIn(response), http.StatusForbidden)
		}
		if got := sessionsOf(t, browserSessions, "alice"); got != 0 {
			t.Errorf("%d sessions left for the old password", got)
		}
	})

	// nothing changes: the same sign-in stands
	t.Run("no change", func(t *testing.T) {
		runtime, browserSessions, users, _ := overlapRuntime(t, 0)
		handler := simpleAuthPostEndpoint(&SimpleAuthConfig{Users: users}, runtime, newLoginThrottle())
		if response := postLogin(t, handler, "alice", "the-old-one"); !signedIn(response) {
			t.Errorf("status %d, want a sign-in", response.Code)
		}
		if got := sessionsOf(t, browserSessions, "alice"); got != 1 {
			t.Errorf("%d sessions, want 1", got)
		}
	})
}

// The second step can follow the password by minutes. A password changed in
// between must not be completed into a session by the right code.
func TestAPendingLoginDoesNotOutliveAPasswordChange(t *testing.T) {
	recordSleeps(t)
	runtime, browserSessions, users, stored := overlapRuntime(t, 0)
	runtime.UseTwoFactor(&codeTwoFactor{code: "123456"})
	handler := simpleAuthPostEndpoint(&SimpleAuthConfig{Users: users}, runtime, newLoginThrottle())

	pending := postLogin(t, handler, "alice", "the-old-one")
	if pending.Code != http.StatusOK {
		t.Fatalf("password step answered with %d, want the code page", pending.Code)
	}
	cookies := pending.Result().Cookies()

	// without a change the code finishes the sign-in
	if code := postCode(handler, cookies, "123456"); code != http.StatusSeeOther && code != http.StatusFound {
		t.Fatalf("the right code answered with %d, want a redirect", code)
	}
	if got := sessionsOf(t, browserSessions, "alice"); got != 1 {
		t.Fatalf("%d sessions after the second step, want 1", got)
	}
	if _, err := browserSessions.EndAllForOwner("alice"); err != nil {
		t.Fatal(err)
	}

	stored.mu.Lock()
	stored.hash = stored.next
	stored.mu.Unlock()

	postCode(handler, cookies, "123456")
	if got := sessionsOf(t, browserSessions, "alice"); got != 0 {
		t.Errorf("%d sessions started from a password step older than the password", got)
	}
}
