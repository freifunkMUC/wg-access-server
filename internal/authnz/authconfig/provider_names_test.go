package authconfig

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	logtest "github.com/sirupsen/logrus/hooks/test"
)

// Identities are told apart by the name of their provider, so an identity
// provider must not be named like the built-in sign-in or like another one.
func TestProviderNamesMustBeDistinct(t *testing.T) {
	tests := map[string]struct {
		config AuthConfig
		want   string
	}{
		"oidc named simple": {
			config: AuthConfig{Multiple: map[string]*ProviderConfig{"simple": {OIDC: &OIDCConfig{}}}},
			want:   "taken by the built-in sign-in",
		},
		"github named basic": {
			config: AuthConfig{ProviderConfig: ProviderConfig{Github: &GithubConfig{Name: "basic", ClientID: "id", ClientSecret: "secret", RedirectURL: "https://vpn.example.com/callback", Users: []string{"alice:7"}}}},
			want:   "taken by the built-in sign-in",
		},
		"two oidc with one name": {
			config: AuthConfig{
				ProviderConfig: ProviderConfig{OIDC: &OIDCConfig{Name: "Company"}},
				Multiple:       map[string]*ProviderConfig{"other": {OIDC: &OIDCConfig{Name: "Company"}}},
			},
			want: "share the name",
		},
		"gitlab and github defaults": {
			config: AuthConfig{Multiple: map[string]*ProviderConfig{
				"GitHub": {Gitlab: &GitlabConfig{Name: "GitHub"}},
				"gh":     {Github: &GithubConfig{Name: "GitHub", ClientID: "id", ClientSecret: "secret", RedirectURL: "https://vpn.example.com/callback", Users: []string{"alice:7"}}},
			}},
			want: "share the name",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			err := tt.config.Validate()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Validate() = %v, want an error containing %q", err, tt.want)
			}
		})
	}

	fine := AuthConfig{
		ProviderConfig: ProviderConfig{OIDC: &OIDCConfig{Name: "Company"}, Simple: &SimpleAuthConfig{}},
		Multiple: map[string]*ProviderConfig{
			"partner": {OIDC: &OIDCConfig{}},
			"local":   {Basic: &BasicAuthConfig{}},
		},
	}
	if err := fine.Validate(); err != nil {
		t.Errorf("distinct names were refused: %v", err)
	}
}

// An empty provider name is what a device from before devices named their
// provider carries, and the sign-in check takes it to say nothing. A provider
// left without a name must not hand that out for its users: anybody with the
// same identifier at another provider would be taken for them.
func TestEveryIdentityProviderHasAName(t *testing.T) {
	// nothing listens there: the discovery fails at once and is not needed
	gone := httptest.NewServer(nil)
	gone.Close()

	config := AuthConfig{
		ProviderConfig: ProviderConfig{
			OIDC:   &OIDCConfig{Issuer: gone.URL, RedirectURL: "https://vpn.example.com/callback"},
			Gitlab: &GitlabConfig{BaseURL: gone.URL, RedirectURL: "https://vpn.example.com/callback/gitlab"},
		},
		Multiple: map[string]*ProviderConfig{
			"code": {Gitlab: &GitlabConfig{BaseURL: gone.URL, RedirectURL: "https://vpn.example.com/callback/code"}},
		},
	}
	if err := config.Validate(); err != nil {
		t.Fatalf("Validate() = %v", err)
	}

	want := map[string]bool{DefaultOIDCName: true, DefaultGitlabName: true, "code": true}
	got := map[string]bool{}
	for _, provider := range config.Providers() {
		got[provider.Name] = true
	}
	if len(got) != len(want) {
		t.Fatalf("providers are named %v, want %v", got, want)
	}
	for name := range want {
		if !got[name] {
			t.Errorf("no provider is named %q: %v", name, got)
		}
		if !config.IdentityProviderNames()[name] {
			t.Errorf("the configuration does not know the name %q", name)
		}
	}

	// A default is a name like any other, and must not be shared either.
	shared := AuthConfig{
		ProviderConfig: ProviderConfig{Gitlab: &GitlabConfig{}},
		Multiple:       map[string]*ProviderConfig{"other": {OIDC: &OIDCConfig{Name: DefaultGitlabName}}},
	}
	if err := shared.Validate(); err == nil || !strings.Contains(err.Error(), "share the name") {
		t.Errorf("Validate() = %v, want an error about the shared name", err)
	}
}

// What the configuration calls the provider is what its users carry.
func TestAnOIDCProviderWithoutANameSignsInUnderTheDefault(t *testing.T) {
	idp, provider, runtime, router := newOIDCFlowWith(t, func(config *OIDCConfig) { config.Name = "" })
	state, nonce, cookies := doLogin(t, provider, runtime)
	idp.tokenNonce = nonce

	rec := doCallback(t, router, state, cookies)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("the sign-in answered %d: %s", rec.Code, rec.Body.String())
	}

	req := httptest.NewRequest("GET", "http://wg-access-server.test/", nil)
	for _, cookie := range rec.Result().Cookies() {
		req.AddCookie(cookie)
	}
	session, err := runtime.GetSession(req)
	if err != nil || session.Identity == nil {
		t.Fatalf("nobody is signed in: %v", err)
	}
	if session.Identity.Provider != DefaultOIDCName {
		t.Errorf("the identity names the provider %q, want %q", session.Identity.Provider, DefaultOIDCName)
	}
}

func TestFormerlyUnnamedProvider(t *testing.T) {
	tests := map[string]struct {
		config AuthConfig
		want   string
	}{
		"none":                 {config: AuthConfig{ProviderConfig: ProviderConfig{OIDC: &OIDCConfig{Name: "Company"}}}},
		"auth.oidc":            {config: AuthConfig{ProviderConfig: ProviderConfig{OIDC: &OIDCConfig{}}}, want: DefaultOIDCName},
		"auth.gitlab":          {config: AuthConfig{ProviderConfig: ProviderConfig{Gitlab: &GitlabConfig{}}}, want: DefaultGitlabName},
		"gitlab under a key":   {config: AuthConfig{Multiple: map[string]*ProviderConfig{"code": {Gitlab: &GitlabConfig{}}}}, want: "code"},
		"oidc under a key":     {config: AuthConfig{Multiple: map[string]*ProviderConfig{"corp": {OIDC: &OIDCConfig{}}}}},
		"two cannot be told":   {config: AuthConfig{ProviderConfig: ProviderConfig{OIDC: &OIDCConfig{}, Gitlab: &GitlabConfig{}}}},
		"github has a default": {config: AuthConfig{ProviderConfig: ProviderConfig{Github: &GithubConfig{}}}},
		// the default written out, as the start-up warning asks for
		"auth.oidc named OIDC":       {config: AuthConfig{ProviderConfig: ProviderConfig{OIDC: &OIDCConfig{Name: DefaultOIDCName}}}, want: DefaultOIDCName},
		"auth.gitlab named GitLab":   {config: AuthConfig{ProviderConfig: ProviderConfig{Gitlab: &GitlabConfig{Name: DefaultGitlabName}}}, want: DefaultGitlabName},
		"gitlab named like its key":  {config: AuthConfig{Multiple: map[string]*ProviderConfig{"code": {Gitlab: &GitlabConfig{Name: "code"}}}}, want: "code"},
		"named beside a named other": {config: AuthConfig{ProviderConfig: ProviderConfig{OIDC: &OIDCConfig{Name: DefaultOIDCName}, Gitlab: &GitlabConfig{Name: "Code"}}}, want: DefaultOIDCName},
		"one named, one not":         {config: AuthConfig{ProviderConfig: ProviderConfig{OIDC: &OIDCConfig{Name: DefaultOIDCName}, Gitlab: &GitlabConfig{}}}},
		"another case is a new name": {config: AuthConfig{ProviderConfig: ProviderConfig{OIDC: &OIDCConfig{Name: "oidc"}}}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got, ok := tt.config.FormerlyUnnamedProvider()
			if got != tt.want || ok != (tt.want != "") {
				t.Errorf("FormerlyUnnamedProvider() = %q, %v, want %q", got, ok, tt.want)
			}
		})
	}
}

// The sign-in buttons link to /signin/{index}, counted through the list of
// providers. A link, a bookmark or a second replica must find the same
// provider behind a number, so the list has an order of its own.
func TestProvidersUnderMultipleKeepTheirOrder(t *testing.T) {
	github := func() *GithubConfig {
		return &GithubConfig{ClientID: "id", ClientSecret: "secret", RedirectURL: "https://vpn.example.com/callback", Users: []string{"alice:7"}}
	}
	want := []string{"alpha", "bravo", "charlie", "delta", "echo", "foxtrot"}

	for range 20 {
		config := AuthConfig{Multiple: map[string]*ProviderConfig{}}
		for _, key := range want {
			config.Multiple[key] = &ProviderConfig{Github: github()}
		}
		var got []string
		for _, provider := range config.Providers() {
			got = append(got, provider.Name)
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("providers in the order %v, want %v", got, want)
		}
	}
}

// The warning about a provider without a name asks for the default to be
// written into the configuration. Once that is done it has nothing to say.
func TestTheWarningAboutAMissingNameEndsWhenItIsFollowed(t *testing.T) {
	hook := logtest.NewGlobal()
	defer hook.Reset()
	warned := func() bool {
		for _, entry := range hook.AllEntries() {
			if strings.Contains(entry.Message, "has no 'name'") {
				return true
			}
		}
		return false
	}

	unnamed := AuthConfig{ProviderConfig: ProviderConfig{OIDC: &OIDCConfig{}}}
	if err := unnamed.Validate(); err != nil {
		t.Fatal(err)
	}
	if !warned() {
		t.Error("no warning for a provider without a name")
	}

	hook.Reset()
	named := AuthConfig{ProviderConfig: ProviderConfig{OIDC: &OIDCConfig{Name: DefaultOIDCName}}}
	if err := named.Validate(); err != nil {
		t.Fatal(err)
	}
	if warned() {
		t.Error("the warning is still given after the name was set as it asks")
	}
}
