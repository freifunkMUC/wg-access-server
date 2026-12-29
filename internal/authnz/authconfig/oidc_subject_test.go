package authconfig

import (
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

// Devices are stored under the subject, so it has to be there, and both
// documents of a sign-in have to name the same one.
func TestOIDCCallbackChecksTheSubject(t *testing.T) {
	tests := []struct {
		name        string
		fromIDToken bool
		idSubject   string
		userInfo    map[string]interface{}
		noIDToken   bool
		status      int
	}{
		{
			name:      "UserInfo and ID token agree",
			idSubject: "alice",
			userInfo:  map[string]interface{}{"sub": "alice"},
			status:    http.StatusSeeOther,
		},
		{
			name:      "a provider without an ID token",
			userInfo:  map[string]interface{}{"sub": "alice"},
			noIDToken: true,
			status:    http.StatusSeeOther,
		},
		{
			name:      "UserInfo about somebody else",
			idSubject: "alice",
			userInfo:  map[string]interface{}{"sub": "bob"},
			status:    http.StatusBadGateway,
		},
		{
			name:      "an empty subject from UserInfo",
			userInfo:  map[string]interface{}{"sub": ""},
			noIDToken: true,
			status:    http.StatusBadGateway,
		},
		{
			name:        "an empty subject in the ID token",
			fromIDToken: true,
			status:      http.StatusBadGateway,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			idp, provider, runtime, router := newOIDCFlowWith(t, func(config *OIDCConfig) {
				config.ClaimsFromIDToken = tt.fromIDToken
			})
			state, nonce, cookies := doLogin(t, provider, runtime)
			idp.tokenNonce = nonce
			idp.extraClaims = map[string]interface{}{"sub": tt.idSubject}
			idp.userInfo = tt.userInfo
			idp.noIDToken = tt.noIDToken

			rec := doCallback(t, router, state, cookies)

			require.Equal(t, tt.status, rec.Code, "body: %s", rec.Body.String())
			if tt.status != http.StatusSeeOther {
				assert.Empty(t, rec.Result().Cookies(), "nobody is signed in")
			}
		})
	}
}

// Only the claim "sub" is the subject. A claim that differs from it in case
// is somebody's own business and must neither stand in for it nor fail the
// sign-in.
func TestIDTokenSubjectIsTheClaimSub(t *testing.T) {
	token := func(payload string) *oauth2.Token {
		raw := "e30." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".signature"
		return (&oauth2.Token{}).WithExtra(map[string]interface{}{"id_token": raw})
	}

	assert.NoError(t, checkIDTokenSubject(token(`{"sub":"alice","Sub":"bob"}`), "alice"))
	assert.NoError(t, checkIDTokenSubject(token(`{"sub":"alice","SUB":7}`), "alice"))
	assert.Error(t, checkIDTokenSubject(token(`{"sub":"bob","Sub":"alice"}`), "alice"))
	assert.Error(t, checkIDTokenSubject(token(`{"Sub":"alice"}`), "alice"), "no claim 'sub' at all")
	assert.Error(t, checkIDTokenSubject(token(`{"sub":7}`), "alice"))
}

// With the claims from the UserInfo endpoint no ID token is verified, so the
// nonce of the one that came with the code is all that ties the code to the
// sign-in this browser started.
func TestOIDCCallbackChecksTheNonceWithUserInfo(t *testing.T) {
	tests := []struct {
		name      string
		nonce     func(own string) string
		noNonce   bool
		noIDToken bool
		status    int
	}{
		{name: "the nonce of this sign-in", nonce: func(own string) string { return own }, status: http.StatusSeeOther},
		{name: "the nonce of another sign-in", nonce: func(string) string { return "nonce-from-another-session" }, status: http.StatusBadGateway},
		{name: "an empty nonce", nonce: func(string) string { return "" }, status: http.StatusBadGateway},
		{name: "a provider that leaves the nonce out", noNonce: true, status: http.StatusSeeOther},
		{name: "a provider without an ID token", noIDToken: true, status: http.StatusSeeOther},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			idp, provider, runtime, router := newOIDCFlowWith(t, func(config *OIDCConfig) {
				config.ClaimsFromIDToken = false
			})
			state, nonce, cookies := doLogin(t, provider, runtime)
			if tt.nonce != nil {
				idp.tokenNonce = tt.nonce(nonce)
			}
			idp.noNonce = tt.noNonce
			idp.noIDToken = tt.noIDToken
			idp.userInfo = map[string]interface{}{"sub": "test-subject"}

			rec := doCallback(t, router, state, cookies)

			require.Equal(t, tt.status, rec.Code, "body: %s", rec.Body.String())
			if tt.status != http.StatusSeeOther {
				assert.Empty(t, rec.Result().Cookies(), "nobody is signed in")
			}
		})
	}
}
