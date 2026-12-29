package authnz

import (
	"testing"

	"github.com/freifunkMUC/wg-access-server/internal/authnz/authconfig"
	"github.com/freifunkMUC/wg-access-server/internal/authnz/authsession"
)

// A session and an API token keep the identity from sign-in, with its claims.
// Taking an identity provider out of the configuration has to reach them, as
// taking a user out of the built-in list does - an admin's token would
// otherwise stay one for as long as it lives.
func TestClaimsMiddlewareRefusesARemovedProvider(t *testing.T) {
	auth := authconfig.AuthConfig{
		ProviderConfig: authconfig.ProviderConfig{
			Github: &authconfig.GithubConfig{},
		},
		Multiple: map[string]*authconfig.ProviderConfig{
			"corp":    {OIDC: &authconfig.OIDCConfig{}},
			"partner": {Gitlab: &authconfig.GitlabConfig{Name: "Partner"}},
		},
	}
	mw := ClaimsMiddleware(appConfig(auth), nil)

	for _, provider := range []string{"corp", "Partner", "GitHub"} {
		if err := mw(&authsession.Identity{Provider: provider, Subject: "alice"}); err != nil {
			t.Errorf("a user of the configured provider %q was refused: %v", provider, err)
		}
	}

	for _, provider := range []string{"removed", "partner", ""} {
		admin := &authsession.Identity{Provider: provider, Subject: "alice"}
		admin.Claims.MakeAdmin()
		expectNotAuthorized(t, mw(admin))
	}
}

// A provider without a name used to store its users with an empty provider
// name. The sessions and API tokens from then still say so, and have to keep
// working - and keep being checked - under the default name it has now.
func TestClaimsMiddlewareKnowsTheFormerlyUnnamedProvider(t *testing.T) {
	tests := map[string]authconfig.AuthConfig{
		"auth.oidc": {
			ProviderConfig: authconfig.ProviderConfig{OIDC: &authconfig.OIDCConfig{AccessClaim: "vpn-access"}},
			Multiple:       map[string]*authconfig.ProviderConfig{"corp": {OIDC: &authconfig.OIDCConfig{}}},
		},
		"auth.gitlab": {
			ProviderConfig: authconfig.ProviderConfig{Gitlab: &authconfig.GitlabConfig{}},
		},
		"auth.multiple.*.gitlab": {
			Multiple: map[string]*authconfig.ProviderConfig{"code": {Gitlab: &authconfig.GitlabConfig{}}},
		},
	}
	for name, auth := range tests {
		t.Run(name, func(t *testing.T) {
			mw := ClaimsMiddleware(appConfig(auth), nil)

			user := &authsession.Identity{Provider: "", Subject: "alice"}
			user.Claims.Add("vpn-access", "true")
			if err := mw(user); err != nil {
				t.Errorf("a session from before the provider had a name was refused: %v", err)
			}

			if auth.OIDC != nil {
				// the access claim is still asked of them, under either name
				expectNotAuthorized(t, mw(&authsession.Identity{Provider: "", Subject: "bob"}))
				expectNotAuthorized(t, mw(&authsession.Identity{Provider: authconfig.DefaultOIDCName, Subject: "bob"}))
			}
		})
	}

	// Two of them: nobody can say which one "" was.
	two := authconfig.AuthConfig{
		ProviderConfig: authconfig.ProviderConfig{OIDC: &authconfig.OIDCConfig{}, Gitlab: &authconfig.GitlabConfig{}},
	}
	expectNotAuthorized(t, ClaimsMiddleware(appConfig(two), nil)(&authsession.Identity{Provider: "", Subject: "alice"}))
}

// The start-up warning asks for the default name to be written into the
// configuration. Doing that used to end what it was meant to keep: the
// provider no longer counted as the one "" stood for, so the sessions from
// v1.6.0 were refused and its API tokens stopped working for good.
func TestClaimsMiddlewareKnowsTheProviderNamedLikeItsDefault(t *testing.T) {
	old := func() *authsession.Identity { return &authsession.Identity{Provider: "", Subject: "alice"} }

	tests := map[string]authconfig.AuthConfig{
		"auth.oidc": {
			ProviderConfig: authconfig.ProviderConfig{OIDC: &authconfig.OIDCConfig{Name: authconfig.DefaultOIDCName}},
		},
		"auth.gitlab": {
			ProviderConfig: authconfig.ProviderConfig{Gitlab: &authconfig.GitlabConfig{Name: authconfig.DefaultGitlabName}},
		},
		"auth.multiple.*.gitlab": {
			Multiple: map[string]*authconfig.ProviderConfig{"code": {Gitlab: &authconfig.GitlabConfig{Name: "code"}}},
		},
	}
	for name, auth := range tests {
		t.Run(name, func(t *testing.T) {
			if err := ClaimsMiddleware(appConfig(auth), nil)(old()); err != nil {
				t.Errorf("an identity from before the provider had a name was refused: %v", err)
			}
		})
	}

	// any other name is a rename, and those identities belong to nobody here
	renamed := authconfig.AuthConfig{ProviderConfig: authconfig.ProviderConfig{OIDC: &authconfig.OIDCConfig{Name: "Company"}}}
	expectNotAuthorized(t, ClaimsMiddleware(appConfig(renamed), nil)(old()))
}
