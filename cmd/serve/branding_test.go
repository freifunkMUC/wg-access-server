package serve

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/freifunkMUC/wg-embed/pkg/wgembed"

	"github.com/freifunkMUC/wg-access-server/internal/branding"
	"github.com/freifunkMUC/wg-access-server/internal/config"
	"github.com/freifunkMUC/wg-access-server/internal/devices"
	"github.com/freifunkMUC/wg-access-server/internal/storage"
	"github.com/freifunkMUC/wg-access-server/internal/websessions"
)

// The sign-in pages need the colours before anybody has signed in.
func TestBrandingNeedsNoSession(t *testing.T) {
	store, err := storage.NewStorage("memory://")
	if err != nil {
		t.Fatal(err)
	}
	look, err := branding.Load(config.BrandingConfig{Colors: config.BrandingColors{Primary: "#1b5e20"}})
	if err != nil {
		t.Fatal(err)
	}
	wg := wgembed.NewNoOpInterface()
	router, err := newRouter(&config.AppConfig{}, devices.New(wg, store, "10.44.0.0/24", ""), store, wg,
		websessions.New(store, time.Hour), look)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]int{"/branding/style.css": http.StatusOK, "/branding/logo": http.StatusNotFound, "/": http.StatusTemporaryRedirect} {
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != want {
			t.Errorf("%s: status %d, want %d", path, recorder.Code, want)
		}
	}
}
