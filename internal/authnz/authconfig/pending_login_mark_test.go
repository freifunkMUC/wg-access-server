package authconfig

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/freifunkMUC/wg-access-server/internal/authnz/authsession"
)

// pendingCookies is the cookie of somebody whose password was right.
func pendingCookies(t *testing.T, runtime *ProviderRuntime, pending *authsession.PendingLogin) []*http.Cookie {
	t.Helper()
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, postURL, nil)
	if err := runtime.SetSession(recorder, request, &authsession.AuthSession{Pending: pending}); err != nil {
		t.Fatal(err)
	}
	return recorder.Result().Cookies()
}

// v1.6.0 kept no mark with a pending login. Somebody who gave their password
// to that version and their code to this one - during the upgrade, or with
// both running side by side - was sent back to the start, and the code or
// recovery code was used up on the way.
func TestAPendingLoginBegunOnTheVersionBeforeIsCompleted(t *testing.T) {
	recordSleeps(t)
	runtime, browserSessions, users, _ := overlapRuntime(t, 0)
	twoFactor := &codeTwoFactor{code: "123456"}
	runtime.UseTwoFactor(twoFactor)
	handler := simpleAuthPostEndpoint(&SimpleAuthConfig{Users: users}, runtime, newLoginThrottle())

	cookies := pendingCookies(t, runtime, &authsession.PendingLogin{
		Subject: "alice", Provider: SimpleAuthProvider, Until: time.Now().Add(time.Minute),
	})

	if code := postCode(handler, cookies, "123456"); code != http.StatusSeeOther && code != http.StatusFound {
		t.Errorf("the right code answered with %d, want a redirect into the web UI", code)
	}
	if got := sessionsOf(t, browserSessions, "alice"); got != 1 {
		t.Errorf("%d sessions after the second step, want 1", got)
	}
}

// A code and a recovery code work once. When the password was changed since
// the first step the sign-in cannot be completed, and that is found out before
// the code is looked at, not after it was spent.
func TestAPasswordChangeIsNoticedBeforeTheCodeIsUsedUp(t *testing.T) {
	recordSleeps(t)
	runtime, browserSessions, users, stored := overlapRuntime(t, 0)
	twoFactor := &codeTwoFactor{code: "123456"}
	runtime.UseTwoFactor(twoFactor)
	throttle := newLoginThrottle()
	handler := simpleAuthPostEndpoint(&SimpleAuthConfig{Users: users}, runtime, throttle)

	pending := postLogin(t, handler, "alice", "the-old-one")
	if pending.Code != http.StatusOK {
		t.Fatalf("password step answered with %d, want the code page", pending.Code)
	}

	stored.mu.Lock()
	stored.hash = stored.next
	stored.mu.Unlock()

	postCode(handler, pending.Result().Cookies(), "123456")
	if got := twoFactor.checks.Load(); got != 0 {
		t.Errorf("the code was checked %d times for a sign-in that could not be completed", got)
	}
	if got := sessionsOf(t, browserSessions, "alice"); got != 0 {
		t.Errorf("%d sessions started from a password step older than the password", got)
	}
	// and it was no attempt at the second step either
	throttle.mu.Lock()
	defer throttle.mu.Unlock()
	if record := throttle.secondFactor["alice"]; record != nil && record.failures != 0 {
		t.Errorf("%d attempts at the second step counted", record.failures)
	}
}

// failingOnce is alice's own password in a storage whose first answer is an
// error: the read for the mark fails, the one for the check works.
type failingOnce struct {
	mu         sync.Mutex
	hash, from string
	reads      int
}

func (f *failingOnce) UserPassword(string) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.reads++; f.reads == 1 {
		return "", "", errors.New("database unreachable")
	}
	return f.hash, f.from, nil
}

// A mark that could not be read leaves nothing to compare later, and in the
// cookie of a pending login it would look like a login begun on the version
// before, which is let through. So the sign-in ends where that happens.
func TestARightPasswordWithoutAMarkIsRefusedOnTheSpot(t *testing.T) {
	for name, secondFactor := range map[string]bool{"with a second factor": true, "without": false} {
		t.Run(name, func(t *testing.T) {
			recordSleeps(t)
			runtime, browserSessions, users, _ := overlapRuntime(t, 0)
			runtime.UsePasswords(&failingOnce{hash: bcryptOf(t, "the-old-one"), from: users[0][len("alice:"):]})
			if secondFactor {
				runtime.UseTwoFactor(&codeTwoFactor{code: "123456"})
			}
			handler := simpleAuthPostEndpoint(&SimpleAuthConfig{Users: users}, runtime, newLoginThrottle())

			response := postLogin(t, handler, "alice", "the-old-one")
			if response.Code != http.StatusServiceUnavailable {
				t.Errorf("status %d, want %d", response.Code, http.StatusServiceUnavailable)
			}
			if cookies := response.Result().Cookies(); len(cookies) != 0 {
				t.Errorf("%d cookies set: a pending login or a session was started", len(cookies))
			}
			if got := sessionsOf(t, browserSessions, "alice"); got != 0 {
				t.Errorf("%d sessions started", got)
			}

			// the storage answers again, and so does the sign-in
			if again := postLogin(t, handler, "alice", "the-old-one"); again.Code == http.StatusServiceUnavailable {
				t.Error("the next attempt was refused as well")
			}
		})
	}
}

// Basic auth has no second step, and ends there as well: it used to answer
// that the password had been changed, which it had not.
func TestBasicAuthWithoutAMarkIsRefusedOnTheSpot(t *testing.T) {
	recordSleeps(t)
	runtime, browserSessions, users, _ := overlapRuntime(t, 0)
	runtime.UsePasswords(&failingOnce{hash: bcryptOf(t, "the-old-one"), from: users[0][len("alice:"):]})
	handler := basicAuthLogin(&BasicAuthConfig{Users: users}, runtime, newLoginThrottle())

	request := httptest.NewRequest(http.MethodGet, "/signin/0", nil)
	request.SetBasicAuth("alice", "the-old-one")
	response := httptest.NewRecorder()
	handler(response, request)

	if response.Code != http.StatusServiceUnavailable {
		t.Errorf("status %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
	if signedIn(response) || sessionsOf(t, browserSessions, "alice") != 0 {
		t.Error("a sign-in whose mark could not be read was completed")
	}
}
