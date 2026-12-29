package web

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// The page must not be kept by the browser: Back after signing out showed
// it again as it was left. What it loads may be cached as before.
func TestThePageIsNotStoredAndItsFilesAre(t *testing.T) {
	build := t.TempDir()
	for name, content := range map[string]string{
		"index.html":    "<!DOCTYPE html><div id=root></div>",
		"assets/app.js": "console.log('app')",
	} {
		path := filepath.Join(build, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	router := routerFor(build)

	for path, noStore := range map[string]bool{
		"/":                 true,
		"/account/password": true, // a route of the web UI, answered with the page
		"/admin/devices":    true,
		"/assets/app.js":    false,
	} {
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != http.StatusOK {
			t.Errorf("%s: status %d", path, recorder.Code)
		}
		got := recorder.Header().Get("Cache-Control")
		if noStore && got != "no-store" {
			t.Errorf("%s: Cache-Control %q, want no-store", path, got)
		}
		if !noStore && got == "no-store" {
			t.Errorf("%s: a static file is not to be stored either", path)
		}
	}
}
