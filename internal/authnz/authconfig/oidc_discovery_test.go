package authconfig

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A provider that is down at start-up does not stop the server, and sign-ins
// work once it is back.
func TestOIDCProviderDownAtStartup(t *testing.T) {
	previous := discoveryRetryAfter
	discoveryRetryAfter = time.Hour
	t.Cleanup(func() { discoveryRetryAfter = previous })

	idp := newFakeIDP(t)
	idp.discoveryDown = true
	provider, runtime, router := oidcFlowFor(t, idp)

	signIn := func() int {
		rec := httptest.NewRecorder()
		provider.Invoke(rec, httptest.NewRequest("GET", "http://wg-access-server.test/signin/0", nil), runtime)
		return rec.Code
	}
	assert.Equal(t, http.StatusServiceUnavailable, signIn())
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest("GET", "http://wg-access-server.test/callback", nil))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)

	// the failure is remembered for a while
	idp.discoveryDown = false
	assert.Equal(t, http.StatusServiceUnavailable, signIn())

	discoveryRetryAfter = 0
	query, cookies := loginLocation(t, provider, runtime)
	idp.tokenNonce = query.Get("nonce")
	rec = doCallback(t, router, query.Get("state"), cookies)
	require.Less(t, rec.Code, http.StatusBadRequest)
}

// A provider that takes the connection and then says nothing must not hold a
// sign-in for as long as the browser cares to wait: the calls of the callback
// have the timeout the discovery has.
func TestOIDCCallbackDoesNotWaitForAProviderThatDoesNotAnswer(t *testing.T) {
	for name, userInfo := range map[string]bool{"the token endpoint": false, "the UserInfo endpoint": true} {
		t.Run(name, func(t *testing.T) {
			idp, provider, runtime, router := newOIDCFlowWith(t, func(config *OIDCConfig) {
				config.ClaimsFromIDToken = !userInfo
			})
			state, nonce, cookies := doLogin(t, provider, runtime)
			idp.tokenNonce = nonce
			idp.userInfo = map[string]interface{}{"sub": "test-subject"}

			previous := discoveryTimeout
			discoveryTimeout = 200 * time.Millisecond
			t.Cleanup(func() { discoveryTimeout = previous })
			idp.stallUserInfo = userInfo
			idp.stalled = make(chan struct{})
			// before the server closes, which waits for its handlers
			defer close(idp.stalled)

			answered := make(chan int, 1)
			go func() { answered <- doCallback(t, router, state, cookies).Code }()

			select {
			case code := <-answered:
				if code != http.StatusBadGateway {
					t.Errorf("the callback answered %d, want %d", code, http.StatusBadGateway)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the callback is still waiting for the provider")
			}
		})
	}
}
