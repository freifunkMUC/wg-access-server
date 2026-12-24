package authconfig

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// maxPictureURLLength bounds what is kept with a session and sent to the UI.
const maxPictureURLLength = 2048

// originHost is a host name or IPv4 address with an optional port. It is
// strict because an origin goes into the Content-Security-Policy header, where
// a ';', a ',' or a space would start something else, and CSP has no IPv6
// literals.
var originHost = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)*(:[0-9]{1,5})?$`)

// plainURL reports whether s has only printable ASCII, without whitespace,
// quotes and the other characters a URL has to percent-encode anyway.
func plainURL(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool {
		return r <= ' ' || r > '~' || strings.ContainsRune("\"'<>\\^`{|}", r)
	})
}

// httpsOrigin returns "https://host[:port]" of an absolute https URL without
// credentials, and false for everything else.
func httpsOrigin(value string) (*url.URL, string, bool) {
	if !plainURL(value) {
		return nil, "", false
	}
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil {
		return nil, "", false
	}
	host := strings.ToLower(u.Host)
	if !originHost.MatchString(host) {
		return nil, "", false
	}
	return u, "https://" + strings.TrimSuffix(host, ":443"), true
}

// parseOrigin reads one entry of pictureOrigins.
func parseOrigin(entry string) (string, error) {
	u, origin, ok := httpsOrigin(entry)
	if !ok || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || strings.Contains(entry, "#") {
		return "", fmt.Errorf("pictureOrigins: %q is not an origin such as \"https://images.example.com\"", entry)
	}
	return origin, nil
}

// pictureURL returns the 'picture' claim if the web UI may load it: an https
// URL on one of the allowed origins. The claim comes from the identity
// provider and is not trusted; anything else is dropped.
func pictureURL(claims map[string]interface{}, allowed []string) string {
	value, ok := claims["picture"].(string)
	if !ok || len(value) > maxPictureURLLength {
		return ""
	}
	u, origin, ok := httpsOrigin(value)
	if !ok {
		return ""
	}
	for _, entry := range allowed {
		if want, err := parseOrigin(entry); err == nil && want == origin {
			return u.String()
		}
	}
	return ""
}

// oidcConfigs returns the configured OIDC providers, by where they are configured.
func (c *AuthConfig) oidcConfigs() map[string]*OIDCConfig {
	configs := map[string]*OIDCConfig{}
	if c.OIDC != nil {
		configs["auth.oidc"] = c.OIDC
	}
	for key, provider := range c.Multiple {
		if provider != nil && provider.OIDC != nil {
			configs["auth.multiple."+key+".oidc"] = provider.OIDC
		}
	}
	return configs
}

func (c *AuthConfig) validatePictureOrigins() error {
	for where, config := range c.oidcConfigs() {
		for _, entry := range config.PictureOrigins {
			if _, err := parseOrigin(entry); err != nil {
				return fmt.Errorf("%s.%w", where, err)
			}
		}
	}
	return nil
}

// PictureOrigins returns every origin a profile picture may be loaded from,
// for the Content-Security-Policy. Entries Validate refuses are left out.
func (c *AuthConfig) PictureOrigins() []string {
	origins := []string{}
	for _, config := range c.oidcConfigs() {
		for _, entry := range config.PictureOrigins {
			if origin, err := parseOrigin(entry); err == nil {
				origins = append(origins, origin)
			}
		}
	}
	slices.Sort(origins)
	return slices.Compact(origins)
}
