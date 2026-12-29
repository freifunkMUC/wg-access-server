package authconfig

import (
	"github.com/freifunkMUC/wg-access-server/internal/authnz/authruntime"
)

const GitlabAuthProvider = "gitlab"

type GitlabConfig struct {
	Name         string   `yaml:"name"`
	BaseURL      string   `yaml:"baseURL"`
	ClientID     string   `yaml:"clientID"`
	ClientSecret string   `yaml:"clientSecret"`
	RedirectURL  string   `yaml:"redirectURL"`
	EmailDomains []string `yaml:"emailDomains"`
}

// DefaultGitlabName is what the users of 'auth.gitlab' carry as their
// provider when it was given no name. Under 'auth.multiple' the key is the
// default, as for the other identity providers.
const DefaultGitlabName = "GitLab"

func (c *GitlabConfig) name(key string) string {
	switch {
	case c.Name != "":
		return c.Name
	case key != "":
		return key
	}
	return DefaultGitlabName
}

func (c *GitlabConfig) Provider() *authruntime.Provider {
	return c.provider("")
}

// provider is Provider for a GitLab configured under auth.multiple, where
// key is the name it has there.
func (c *GitlabConfig) provider(key string) *authruntime.Provider {
	o := OIDCConfig{
		Name:         c.name(key),
		Issuer:       c.BaseURL,
		ClientID:     c.ClientID,
		ClientSecret: c.ClientSecret,
		RedirectURL:  c.RedirectURL,
		// No scopes of our own: the OIDC provider asks for "openid" and
		// "profile", and adds "email" when emailDomains is configured.
		// Hardcoding "openid" here used to make every login fail with
		// "Missing or invalid email address", because GitLab only returns the
		// address with that scope.
		EmailDomains: c.EmailDomains,
	}
	p := o.Provider()
	p.Type = GitlabAuthProvider
	p.Name = c.name(key)
	p.Branding = authruntime.ProviderBranding{
		Background: "#fc6d26",
		Color:      "white",
		Icon:       svgDataURL(gitlabIcon),
	}
	return p
}
