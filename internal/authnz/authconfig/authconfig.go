package authconfig

import (
	"fmt"
	"sort"
	"strings"

	"github.com/freifunkMUC/wg-access-server/internal/authnz/authruntime"
	"github.com/sirupsen/logrus"
)

type ProviderConfig struct {
	OIDC   *OIDCConfig       `yaml:"oidc"`
	Gitlab *GitlabConfig     `yaml:"gitlab"`
	Github *GithubConfig     `yaml:"github"`
	Basic  *BasicAuthConfig  `yaml:"basic"`
	Simple *SimpleAuthConfig `yaml:"simple"`
}

type AuthConfig struct {
	SessionStore *SessionStoreConfig `yaml:"sessionStore"`
	// Embed ProviderConfig for backwards compatibility
	ProviderConfig `yaml:",inline"`
	Multiple       map[string]*ProviderConfig `yaml:"multiple"`
}

type SessionStoreConfig struct {
	Secret string `yaml:"secret"`
	// Secure marks the session cookie as Secure, so browsers only send it
	// over HTTPS. It defaults to false because the web UI is also served
	// over plain HTTP on `port` (see cmd/serve), which is the documented
	// setup when TLS is terminated by a reverse proxy in front of
	// wg-access-server. Turn it on whenever the UI is reachable over
	// HTTPS only.
	Secure bool `yaml:"secure"`
	// MaxAge is how long a session stays valid, as a duration such as "24h".
	// The claims of a session - including whether the user is an admin and
	// whether they still have access - are taken from the identity provider
	// when the session is created and are not re-checked afterwards, so this
	// is also how long it takes for access revoked at the provider to take
	// effect. There is no server-side session store to invalidate.
	// Defaults to 720h (30 days).
	MaxAge string `yaml:"maxAge"`
}

func (c *AuthConfig) IsEnabled() bool {
	return c.OIDC != nil || c.Gitlab != nil || c.Github != nil || c.Basic != nil || c.Simple != nil || len(c.Multiple) > 0
}

// Validate reports a provider configuration that would not work, before the
// server starts with it.
func (c *AuthConfig) Validate() error {
	if c.Github != nil {
		if err := c.Github.Validate(); err != nil {
			return fmt.Errorf("auth.github: %w", err)
		}
	}
	for name, provider := range c.Multiple {
		if provider.Github != nil {
			if err := provider.Github.Validate(); err != nil {
				return fmt.Errorf("auth.multiple.%s.github: %w", name, err)
			}
		}
	}

	if err := c.validatePictureOrigins(); err != nil {
		return err
	}

	// The name is how a user's identity says where it came from: the admin
	// rule of the built-in sign-in, the OIDC access claim and the second
	// factor all look it up by name. An identity provider named like the
	// built-in sign-in, or two sharing a name, would be taken for each other.
	names := c.identityProviderNames()
	sorted := make([]string, 0, len(names))
	for name := range names {
		sorted = append(sorted, name)
	}
	sort.Strings(sorted)
	for _, name := range sorted {
		where := names[name]
		sort.Strings(where)
		if name == BasicAuthProvider || name == SimpleAuthProvider {
			return fmt.Errorf("%s: the name %q is taken by the built-in sign-in, give the provider another one", where[0], name)
		}
		if len(where) > 1 {
			return fmt.Errorf("%s share the name %q: their users could not be told apart, give each provider its own", strings.Join(where, " and "), name)
		}
	}
	if name, written, ok := c.formerlyUnnamedProvider(); ok && !written {
		logrus.Warnf("An identity provider has no 'name' and is called %q. Set exactly that name in the configuration: sessions and API tokens from v1.6.0 and before keep working under it, and any other name makes its users somebody of another provider", name)
	}
	return nil
}

// identityProviderNames returns where each identity provider is configured,
// by the name its users carry - with the defaults Providers() applies.
func (c *AuthConfig) identityProviderNames() map[string][]string {
	names := map[string][]string{}
	add := func(name, where string) {
		names[name] = append(names[name], where)
	}

	if c.OIDC != nil {
		add(c.OIDC.name(), "auth.oidc")
	}
	if c.Gitlab != nil {
		add(c.Gitlab.name(""), "auth.gitlab")
	}
	if c.Github != nil {
		add(c.Github.name(), "auth.github")
	}
	for key, provider := range c.Multiple {
		if provider == nil {
			continue
		}
		if provider.OIDC != nil {
			name := provider.OIDC.Name
			if name == "" {
				name = key
			}
			add(name, "auth.multiple."+key+".oidc")
		}
		if provider.Gitlab != nil {
			add(provider.Gitlab.name(key), "auth.multiple."+key+".gitlab")
		}
		if provider.Github != nil {
			name := provider.Github.Name
			if name == "" {
				name = key
			}
			add(name, "auth.multiple."+key+".github")
		}
	}
	return names
}

// IdentityProviderNames returns the names the users of the configured
// identity providers carry. A session or an API token naming another one
// belongs to a provider that was removed or renamed.
func (c *AuthConfig) IdentityProviderNames() map[string]bool {
	names := map[string]bool{}
	for name := range c.identityProviderNames() {
		names[name] = true
	}
	return names
}

// FormerlyUnnamedProvider returns the name of the one identity provider
// whose users were stored with an empty provider name before the defaults
// existed: sessions and API tokens from then still say "", and mean this
// provider. That is one without a name in the configuration, which runs under
// its default - and still one whose name is that default written out, which
// is what the start-up warning asks for. With several such providers nobody
// can tell which one "" was, and there is no answer.
func (c *AuthConfig) FormerlyUnnamedProvider() (string, bool) {
	name, _, ok := c.formerlyUnnamedProvider()
	return name, ok
}

// formerlyUnnamedProvider also says whether the name is written in the
// configuration by now.
func (c *AuthConfig) formerlyUnnamedProvider() (name string, written bool, ok bool) {
	type candidate struct {
		name    string
		written bool
	}
	var candidates []candidate
	add := func(configured, byDefault string) {
		if configured == "" || configured == byDefault {
			candidates = append(candidates, candidate{name: byDefault, written: configured != ""})
		}
	}
	if c.OIDC != nil {
		add(c.OIDC.Name, DefaultOIDCName)
	}
	if c.Gitlab != nil {
		add(c.Gitlab.Name, DefaultGitlabName)
	}
	for key, provider := range c.Multiple {
		if provider != nil && provider.Gitlab != nil {
			add(provider.Gitlab.Name, key)
		}
	}
	if len(candidates) != 1 {
		return "", false, false
	}
	return candidates[0].name, candidates[0].written, true
}

// PolicyNames returns the access policies the rules of each provider name,
// so that the configuration can be checked against the policies themselves.
func (c *AuthConfig) PolicyNames() map[string][]string {
	names := map[string][]string{}
	add := func(provider string, config *ProviderConfig) {
		if config.OIDC == nil {
			return
		}
		for name := range config.OIDC.PolicyMapping {
			names[provider] = append(names[provider], name)
		}
	}

	add("auth.oidc", &c.ProviderConfig)
	for name, provider := range c.Multiple {
		add("auth.multiple."+name, provider)
	}
	return names
}

// HasPassword says whether a provider keeps its passwords here. Only the
// built-in ones do; with an identity provider the password is theirs.
func HasPassword(provider string) bool {
	return provider == BasicAuthProvider || provider == SimpleAuthProvider
}

// ConfiguredEntry returns the htpasswd entry the configuration holds for
// somebody, across every built-in provider it names, and whether it names them
// at all. Two providers listing the same username is a configuration nobody
// should write; the first entry found wins, as it does at sign-in.
func (c *AuthConfig) ConfiguredEntry(subject string) (string, bool) {
	for _, users := range c.userLists() {
		for _, user := range users {
			if name, entry, ok := parsehtpassword(user); ok && name == subject {
				return entry, true
			}
		}
	}
	return "", false
}

// ConfiguredUsernames returns everybody the built-in providers name. The
// configuration is read once at start, so this is too: it is asked on every
// request, and a malformed entry is reported once rather than each time.
func (c *AuthConfig) ConfiguredUsernames() map[string]bool {
	names := map[string]bool{}
	for _, users := range c.userLists() {
		for _, user := range users {
			if name, _, ok := parsehtpassword(user); ok {
				names[name] = true
			}
		}
	}
	return names
}

// userLists returns the users of every built-in provider the configuration
// names, in the order a sign-in looks at them.
func (c *AuthConfig) userLists() [][]string {
	lists := [][]string{}
	add := func(config *ProviderConfig) {
		if config.Basic != nil {
			lists = append(lists, config.Basic.Users)
		}
		if config.Simple != nil {
			lists = append(lists, config.Simple.Users)
		}
	}
	add(&c.ProviderConfig)
	for _, provider := range c.Multiple {
		add(provider)
	}
	return lists
}

// ConfiguredEntries is how many users the built-in providers list. None means
// nobody signs in with a password this server keeps.
func (c *AuthConfig) ConfiguredEntries() int {
	count := 0
	add := func(config *ProviderConfig) {
		if config.Basic != nil {
			count += len(config.Basic.Users)
		}
		if config.Simple != nil {
			count += len(config.Simple.Users)
		}
	}
	add(&c.ProviderConfig)
	for _, provider := range c.Multiple {
		add(provider)
	}
	return count
}

func (c *AuthConfig) DesiresSignInPage() bool {
	// Basic auth is the only that truly needs the sign-in button
	if c.Basic != nil {
		return true
	}
	for _, provider := range c.Multiple {
		if provider.Basic != nil {
			return true
		}
	}
	return false
}

func (c *AuthConfig) Providers() []*authruntime.Provider {
	providers := []*authruntime.Provider{}

	// backwards compatible auth fields via embedded ProviderConfig
	if c.OIDC != nil {
		providers = append(providers, c.OIDC.Provider())
	}
	if c.Gitlab != nil {
		providers = append(providers, c.Gitlab.Provider())
	}
	if c.Github != nil {
		providers = append(providers, c.Github.Provider())
	}
	if c.Basic != nil {
		providers = append(providers, c.Basic.Provider())
	}
	if c.Simple != nil {
		providers = append(providers, c.Simple.Provider())
	}

	// In the order of their keys, not in the one Go happens to walk the map
	// in: /signin/{index} counts through this list, and has to mean the same
	// provider after a restart and on every replica.
	keys := make([]string, 0, len(c.Multiple))
	for name := range c.Multiple {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	for _, name := range keys {
		providerConfig := c.Multiple[name]
		if providerConfig.OIDC != nil {
			// Set the name if not already set
			if providerConfig.OIDC.Name == "" {
				providerConfig.OIDC.Name = name
			}
			providers = append(providers, providerConfig.OIDC.Provider())
		}
		if providerConfig.Gitlab != nil {
			providers = append(providers, providerConfig.Gitlab.provider(name))
		}
		if providerConfig.Github != nil {
			if providerConfig.Github.Name == "" {
				providerConfig.Github.Name = name
			}
			providers = append(providers, providerConfig.Github.Provider())
		}
		if providerConfig.Basic != nil {
			providers = append(providers, providerConfig.Basic.Provider())
		}
		if providerConfig.Simple != nil {
			providers = append(providers, providerConfig.Simple.Provider())
		}
	}

	return providers
}
