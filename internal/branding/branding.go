// Package branding adapts the look of the web UI to the operator: two colours
// and a logo. It cannot change or hide the footer that names the developers.
package branding

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"time"

	"github.com/gorilla/mux"
	"github.com/sirupsen/logrus"

	"github.com/freifunkMUC/wg-access-server/internal/config"
)

const (
	stylePath = "/branding/style.css"
	logoPath  = "/branding/logo"

	maxLogoSize = 256 << 10

	// An SVG can carry scripts. The pages only ever show it as an image,
	// where they do not run; this covers somebody opening its address.
	svgPolicy = "default-src 'none'; style-src 'unsafe-inline'; sandbox"
)

// Branding is the checked configuration. Its zero value is the default look.
type Branding struct {
	// PrimaryColor and SecondaryColor are "#rrggbb", or both empty.
	PrimaryColor   string
	SecondaryColor string

	logo     []byte
	logoType string
	logoHash string
}

// The colours end up in a stylesheet, so nothing but this form gets through.
var colorFormat = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// Load checks the configuration and reads the logo, once.
func Load(conf config.BrandingConfig) (*Branding, error) {
	b := &Branding{PrimaryColor: conf.Colors.Primary, SecondaryColor: conf.Colors.Secondary}

	if b.SecondaryColor != "" && b.PrimaryColor == "" {
		return nil, errors.New("branding.colors.secondary needs branding.colors.primary")
	}
	for _, c := range []struct{ key, value string }{{"primary", b.PrimaryColor}, {"secondary", b.SecondaryColor}} {
		if c.value == "" {
			continue
		}
		if !colorFormat.MatchString(c.value) {
			return nil, fmt.Errorf("branding.colors.%s must look like #1976d2, but is %q", c.key, c.value)
		}
		if contrast(parseColor(c.value), white) < minContrast {
			logrus.Warnf("branding.colors.%s %s is hard to read on a white background, a darker colour is easier on the eyes", c.key, c.value)
		}
	}
	if b.SecondaryColor == "" {
		b.SecondaryColor = b.PrimaryColor
	}

	if conf.LogoFile != "" {
		if err := b.loadLogo(conf.LogoFile); err != nil {
			return nil, fmt.Errorf("branding.logoFile: %w", err)
		}
	}
	return b, nil
}

func (b *Branding) loadLogo(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()

	logo, err := io.ReadAll(io.LimitReader(file, maxLogoSize+1))
	if err != nil {
		return err
	}
	if len(logo) > maxLogoSize {
		return fmt.Errorf("%s is larger than %d KiB", path, maxLogoSize>>10)
	}

	// By content, not by name: a mounted file may be called anything.
	switch detected := http.DetectContentType(logo); {
	case detected == "image/png" || detected == "image/webp":
		b.logoType = detected
	case isSVG(logo):
		b.logoType = "image/svg+xml"
	default:
		return fmt.Errorf("%s is neither a PNG, a WebP nor an SVG image", path)
	}

	hash := sha256.Sum256(logo)
	b.logo, b.logoHash = logo, hex.EncodeToString(hash[:8])
	return nil
}

func isSVG(data []byte) bool {
	decoder := xml.NewDecoder(bytes.NewReader(data))
	for {
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		if start, ok := token.(xml.StartElement); ok {
			return start.Name.Local == "svg"
		}
	}
}

// LogoURL is where the browser finds the logo, or empty without one. It
// changes with the logo, so that a browser never shows an old one.
func (b *Branding) LogoURL() string {
	if b.logo == nil {
		return ""
	}
	return logoPath + "?v=" + b.logoHash
}

// RegisterRoutes serves the stylesheet of the sign-in pages and the logo.
// Both are for everybody: they are on the page somebody signs in with.
func (b *Branding) RegisterRoutes(router *mux.Router) {
	style := []byte(b.stylesheet())
	hash := sha256.Sum256(style)
	etag := `"` + hex.EncodeToString(hash[:8]) + `"`
	router.HandleFunc(stylePath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("ETag", etag)
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(style))
	})

	router.HandleFunc(logoPath, func(w http.ResponseWriter, r *http.Request) {
		if b.logo == nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", b.logoType)
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Header().Set("ETag", `"`+b.logoHash+`"`)
		if b.logoType == "image/svg+xml" {
			w.Header().Set("Content-Security-Policy", svgPolicy)
		}
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(b.logo))
	})
}
