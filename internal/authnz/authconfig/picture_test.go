package authconfig

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var allowedPictures = []string{"https://images.example.com", "https://cdn.example.com:8443"}

func TestPictureURL(t *testing.T) {
	long := "https://images.example.com/" + strings.Repeat("a", maxPictureURLLength)
	longest := long[:maxPictureURLLength]
	kept := map[string]string{
		"plain":              "https://images.example.com/u/alice.png",
		"query":              "https://images.example.com/u/1?s=96&d=mp",
		"host in upper case": "https://IMAGES.example.com/a.png",
		"default port":       "https://images.example.com:443/a.png",
		"other port":         "https://cdn.example.com:8443/a.png",
		// stays encoded: it is never decoded on the way to the UI
		"encoded markup":    "https://images.example.com/%22%3E%3Cscript%3Ealert(1)%3C/script%3E",
		"encoded line feed": "https://images.example.com/a%0d%0aSet-Cookie:x",
		"at the limit":      longest,
	}
	for name, value := range kept {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, value, pictureURL(map[string]interface{}{"picture": value}, allowedPictures))
		})
	}

	assert.Equal(t, "https://images.example.com/a.png",
		pictureURL(map[string]interface{}{"picture": "HtTpS://images.example.com/a.png"}, allowedPictures))

	dropped := map[string]interface{}{
		"missing":                nil,
		"number":                 42,
		"bool":                   true,
		"list":                   []interface{}{"https://images.example.com/a.png"},
		"object":                 map[string]interface{}{"url": "https://images.example.com/a.png"},
		"empty":                  "",
		"http":                   "http://images.example.com/a.png",
		"data":                   "data:image/png;base64,AAAA",
		"data svg":               "data:image/svg+xml,<svg onload=alert(1)>",
		"blob":                   "blob:https://images.example.com/1234",
		"javascript":             "javascript:alert(1)",
		"javascript mixed case":  "JaVaScRiPt:alert(1)",
		"javascript with host":   "javascript://images.example.com/%0aalert(1)",
		"vbscript":               "vbscript:msgbox",
		"file":                   "file:///etc/passwd",
		"protocol relative":      "//images.example.com/a.png",
		"relative":               "/a.png",
		"opaque":                 "https:images.example.com",
		"no host":                "https:///a.png",
		"one slash":              "https:/images.example.com/a.png",
		"user":                   "https://a@images.example.com/a.png",
		"allowed host as user":   "https://images.example.com@evil.example/a.png",
		"backslash":              "https://images.example.com\\@evil.example/a.png",
		"encoded slash in host":  "https://images.example.com%2f@evil.example/",
		"encoded host":           "https://images%2Eexample%2Ecom/a.png",
		"other host":             "https://evil.example/a.png",
		"subdomain":              "https://a.images.example.com/a.png",
		"suffix":                 "https://images.example.com.evil.example/a.png",
		"port not allowed":       "https://images.example.com:8443/a.png",
		"trailing dot":           "https://images.example.com./a.png",
		"double quote":           "https://images.example.com/a\".png",
		"single quote":           "https://images.example.com/a'.png",
		"break out of attribute": "https://images.example.com/\"><script>alert(1)</script>",
		"event handler":          "https://images.example.com/x\" onerror=\"alert(1)",
		"angle brackets":         "https://images.example.com/<svg>",
		"css":                    "https://images.example.com/){background:url(x)}",
		"space":                  "https://images.example.com/a b.png",
		"leading space":          " https://images.example.com/a.png",
		"trailing line feed":     "https://images.example.com/a.png\n",
		"tab in scheme":          "java\tscript:alert(1)",
		"tab in path":            "https://images.example.com/a\t.png",
		"carriage return":        "https://images.example.com/a\r\nX: y",
		"null byte":              "https://images.example.com/a\x00.png",
		"delete":                 "https://images.example.com/a\x7f",
		"non-breaking space":     "https://images.example.com/a\u00a0b",
		"line separator":         "https://images.example.com/a\u2028b",
		"right-to-left override": "https://images.example.com/\u202egnp.exe",
		"unicode host":           "https://im\u00e4ges.example.com/a.png",
		"fullwidth dot":          "https://images\uff0eexample.com/a.png",
		"csp characters in host": "https://images.example.com;script-src/a.png",
		"csp comma in host":      "https://images.example.com,evil.example/a.png",
		"wildcard":               "https://*/a.png",
		"invalid escape":         "https://images.example.com/%zz",
		"over long":              long[:maxPictureURLLength+1],
		"very long":              long + strings.Repeat("a", 1<<20),
	}
	for name, value := range dropped {
		t.Run(name, func(t *testing.T) {
			assert.Empty(t, pictureURL(map[string]interface{}{"picture": value}, allowedPictures))
		})
	}

	assert.Empty(t, pictureURL(map[string]interface{}{"picture": "https://images.example.com/a.png"}, nil),
		"without pictureOrigins there are no pictures")
}

func TestPictureOriginsAreValidated(t *testing.T) {
	for _, entry := range []string{
		"", "*", "https://*", "https://*.example.com", "https:", "images.example.com", "http://images.example.com",
		"data:", "'unsafe-inline'", "https://images.example.com/path", "https://images.example.com?x",
		"https://images.example.com#x", "https://images.example.com#", "https://user@images.example.com",
		"https://images.example.com; script-src *", "https://images.example.com;script-src", "https://a.example,https://b.example",
		"https://a.example https://b.example", "https://a.example\n", "https://a.example'", "https://a.example\"",
		"https://[::1]", "https://im\u00e4ges.example.com",
	} {
		config := &AuthConfig{ProviderConfig: ProviderConfig{OIDC: &OIDCConfig{Name: "a", PictureOrigins: []string{entry}}}}
		assert.ErrorContains(t, config.Validate(), "auth.oidc.pictureOrigins", "entry %q", entry)
		assert.Empty(t, config.PictureOrigins(), "entry %q", entry)
	}
}

func TestPictureOriginsFromConfiguration(t *testing.T) {
	var config AuthConfig
	require.NoError(t, yaml.Unmarshal([]byte(`
oidc:
  name: a
  pictureOrigins: ["https://Images.example.com/", "https://cdn.example.com:443"]
multiple:
  second:
    oidc:
      pictureOrigins: ["https://images.example.com"]
`), &config))

	require.NoError(t, config.Validate())
	assert.Equal(t, []string{"https://cdn.example.com", "https://images.example.com"}, config.PictureOrigins())
}

func TestPictureClaimReachesTheIdentity(t *testing.T) {
	const picture = "https://images.example.com/alice.png"
	for name, test := range map[string]struct {
		claim   interface{}
		origins []string
		want    string
	}{
		"allowed":     {picture, allowedPictures, picture},
		"not enabled": {picture, nil, ""},
		"hostile":     {"javascript:alert(1)", allowedPictures, ""},
		"wrong type":  {[]string{picture}, allowedPictures, ""},
	} {
		t.Run(name, func(t *testing.T) {
			idp, provider, runtime, router := newOIDCFlowWith(t, func(c *OIDCConfig) { c.PictureOrigins = test.origins })
			idp.extraClaims = map[string]interface{}{"picture": test.claim}

			state, nonce, cookies := doLogin(t, provider, runtime)
			idp.tokenNonce = nonce
			callbackRecorder := doCallback(t, router, state, cookies)
			require.Equal(t, http.StatusSeeOther, callbackRecorder.Code, callbackRecorder.Body.String())

			sessionReq := httptest.NewRequest(http.MethodGet, "/", nil)
			for _, cookie := range callbackRecorder.Result().Cookies() {
				sessionReq.AddCookie(cookie)
			}
			session, err := runtime.GetSession(sessionReq)
			require.NoError(t, err)
			require.NotNil(t, session.Identity)
			assert.Equal(t, test.want, session.Identity.Picture)
		})
	}
}
