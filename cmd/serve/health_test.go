package serve

import (
	"errors"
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

// unreachableStorage answers a ping like a database that is away.
type unreachableStorage struct{ storage.Storage }

func (unreachableStorage) Ping() error { return errors.New("database unreachable") }

// Liveness must not depend on the database, readiness does.
func TestHealthEndpointsWithoutStorage(t *testing.T) {
	store, err := storage.NewStorage("memory://")
	if err != nil {
		t.Fatal(err)
	}
	look, err := branding.Load(config.BrandingConfig{})
	if err != nil {
		t.Fatal(err)
	}
	away := unreachableStorage{store}
	wg := wgembed.NewNoOpInterface()
	router, err := newRouter(&config.AppConfig{}, devices.New(wg, away, "10.44.0.0/24", ""), away, wg,
		websessions.New(away, time.Hour), look)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]int{"/health": http.StatusInternalServerError, "/health/live": http.StatusOK} {
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != want {
			t.Errorf("%s: status %d, want %d", path, recorder.Code, want)
		}
	}
}
