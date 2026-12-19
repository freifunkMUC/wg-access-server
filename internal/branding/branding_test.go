package branding

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/sirupsen/logrus/hooks/test"

	"github.com/freifunkMUC/wg-access-server/internal/config"
)

const (
	svgLogo = `<?xml version="1.0"?><!-- logo --><svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`
	pngLogo = "\x89PNG\r\n\x1a\n and so on"
)

func writeLogo(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "logo")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func get(t *testing.T, b *Branding, url string, header http.Header) *httptest.ResponseRecorder {
	t.Helper()
	router := mux.NewRouter()
	b.RegisterRoutes(router)
	request := httptest.NewRequest(http.MethodGet, url, nil)
	request.Header = header
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	return recorder
}

func TestLoadRefusesWhatIsNotAColour(t *testing.T) {
	for _, value := range []string{"red", "#fff", "1b5e20", "#12345g", "#1b5e20;", "#1b5e20\n", "url(//example.com)", "#1b5e20} body{display:none"} {
		if _, err := Load(config.BrandingConfig{Colors: config.BrandingColors{Primary: value}}); err == nil {
			t.Errorf("primary %q was accepted", value)
		}
		if _, err := Load(config.BrandingConfig{Colors: config.BrandingColors{Primary: "#1b5e20", Secondary: value}}); err == nil {
			t.Errorf("secondary %q was accepted", value)
		}
	}
	if _, err := Load(config.BrandingConfig{Colors: config.BrandingColors{Secondary: "#1b5e20"}}); err == nil {
		t.Error("a secondary colour was accepted without a primary one")
	}
}

func TestSecondaryColorDefaultsToPrimary(t *testing.T) {
	b, err := Load(config.BrandingConfig{Colors: config.BrandingColors{Primary: "#1b5e20"}})
	if err != nil {
		t.Fatal(err)
	}
	if b.SecondaryColor != "#1b5e20" {
		t.Errorf("got %q", b.SecondaryColor)
	}
}

// Installations without any branding have to look the way they did.
func TestDefaultLookIsUntouched(t *testing.T) {
	b, err := Load(config.BrandingConfig{})
	if err != nil {
		t.Fatal(err)
	}
	style := get(t, b, stylePath, nil)
	if style.Code != http.StatusOK || style.Body.Len() != 0 {
		t.Errorf("stylesheet: status %d, %q", style.Code, style.Body)
	}
	if b.LogoURL() != "" {
		t.Errorf("logo URL without a logo: %q", b.LogoURL())
	}
	if logo := get(t, b, logoPath, nil); logo.Code != http.StatusNotFound {
		t.Errorf("logo: status %d", logo.Code)
	}
}

func TestLogoIsServedByItsContent(t *testing.T) {
	for _, tc := range []struct{ name, content, contentType string }{
		{"svg", svgLogo, "image/svg+xml"},
		{"png", pngLogo, "image/png"},
		{"webp", "RIFF\x00\x00\x00\x00WEBPVP8 ", "image/webp"},
	} {
		b, err := Load(config.BrandingConfig{LogoFile: writeLogo(t, tc.content)})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		logo := get(t, b, b.LogoURL(), nil)
		if logo.Code != http.StatusOK || logo.Body.String() != tc.content {
			t.Errorf("%s: status %d, %d bytes", tc.name, logo.Code, logo.Body.Len())
		}
		if got := logo.Header().Get("Content-Type"); got != tc.contentType {
			t.Errorf("%s: content type %q", tc.name, got)
		}
		again := get(t, b, b.LogoURL(), http.Header{"If-None-Match": {logo.Header().Get("ETag")}})
		if again.Code != http.StatusNotModified {
			t.Errorf("%s: status %d for an unchanged logo", tc.name, again.Code)
		}
	}
}

// Opened on its own, an SVG is a document whose scripts would run as the web UI.
func TestSVGCannotRunScripts(t *testing.T) {
	b, err := Load(config.BrandingConfig{LogoFile: writeLogo(t, svgLogo)})
	if err != nil {
		t.Fatal(err)
	}
	policy := get(t, b, b.LogoURL(), nil).Header().Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "sandbox"} {
		if !strings.Contains(policy, want) {
			t.Errorf("policy %q lacks %q", policy, want)
		}
	}
}

func TestLoadRefusesOtherFiles(t *testing.T) {
	for name, content := range map[string]string{
		"html":      "<!DOCTYPE html><html><svg></svg></html>",
		"text":      "logo",
		"empty":     "",
		"gif":       "GIF89a",
		"too large": pngLogo + strings.Repeat("x", maxLogoSize),
	} {
		if _, err := Load(config.BrandingConfig{LogoFile: writeLogo(t, content)}); err == nil {
			t.Errorf("%s was accepted as a logo", name)
		}
	}
	if _, err := Load(config.BrandingConfig{LogoFile: "/does/not/exist"}); err == nil {
		t.Error("a missing file was accepted")
	}
}

// Whatever the operator picks, the links on the sign-in pages - the one to the
// source is one of them - and the labels of the buttons stay readable.
func TestTextStaysReadable(t *testing.T) {
	for _, value := range []string{"#000000", "#ffffff", "#ffeb3b", "#1b5e20", "#1a1a1a", "#777777", "#0000ff"} {
		c := parseColor(value)
		if got := contrast(readableOn(c, white, black), white); got < minTextContrast {
			t.Errorf("%s as a link on white: %.1f", value, got)
		}
		if got := contrast(readableOn(c, darkCard, white), darkCard); got < minTextContrast {
			t.Errorf("%s as a link on the dark card: %.1f", value, got)
		}
		if got := contrast(textOn(c), c); got < minContrast {
			t.Errorf("a label on %s: %.1f", value, got)
		}
	}
}

// The name is in the middle of a gradient between the two colours.
func TestNameIsReadableOnTheGradient(t *testing.T) {
	b, err := Load(config.BrandingConfig{Colors: config.BrandingColors{Primary: "#ffeb3b", Secondary: "#4e342e"}})
	if err != nil {
		t.Fatal(err)
	}
	if style := b.stylesheet(); !strings.Contains(style, ".brand { color: #ffffff; }") {
		t.Errorf("the name is not white in:\n%s", style)
	}
}

func TestHardToReadColourIsReportedOnce(t *testing.T) {
	hook := test.NewGlobal()
	defer hook.Reset()
	if _, err := Load(config.BrandingConfig{Colors: config.BrandingColors{Primary: "#ffeb3b"}}); err != nil {
		t.Fatal(err)
	}
	if got := len(hook.AllEntries()); got != 1 {
		t.Errorf("%d warnings", got)
	}
}

func TestStylesheetNeverTouchesTheFooterText(t *testing.T) {
	b, err := Load(config.BrandingConfig{Colors: config.BrandingColors{Primary: "#1b5e20"}, LogoFile: writeLogo(t, pngLogo)})
	if err != nil {
		t.Fatal(err)
	}
	style := get(t, b, stylePath, nil).Body.String()
	if !strings.Contains(style, "#1b5e20") || !strings.Contains(style, b.LogoURL()) {
		t.Errorf("colour or logo missing in:\n%s", style)
	}
	if strings.Contains(style, "footer {") || strings.Count(style, "display: none") != 1 {
		t.Errorf("more than the key is hidden in:\n%s", style)
	}
}
