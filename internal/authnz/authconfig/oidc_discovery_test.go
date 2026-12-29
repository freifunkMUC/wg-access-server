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
