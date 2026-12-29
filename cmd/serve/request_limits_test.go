package serve

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/freifunkMUC/wg-embed/pkg/wgembed"

	"github.com/freifunkMUC/wg-access-server/internal/branding"
	"github.com/freifunkMUC/wg-access-server/internal/config"
	"github.com/freifunkMUC/wg-access-server/internal/devices"
	"github.com/freifunkMUC/wg-access-server/internal/storage"
	"github.com/freifunkMUC/wg-access-server/internal/websessions"
)

func serverForLimits(t *testing.T) *httptest.Server {
	t.Helper()
	store, err := storage.NewStorage("memory://")
	if err != nil {
		t.Fatal(err)
	}
	look, err := branding.Load(config.BrandingConfig{})
	if err != nil {
		t.Fatal(err)
	}
	wg := wgembed.NewNoOpInterface()
	router, err := newRouter(&config.AppConfig{}, devices.New(wg, store, "10.44.0.0/24", ""), store, wg,
		websessions.New(store, time.Hour), look)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	return server
}

// An upload nobody asked for must not be kept: net/http writes the files of
// a multipart form to the temporary directory, and they stayed there.
func TestAnUploadLeavesNothingOnTheDisk(t *testing.T) {
	temp := t.TempDir()
	t.Setenv("TMPDIR", temp)
	server := serverForLimits(t)

	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	file, err := form.CreateFormFile("file", "upload.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(make([]byte, 33<<20)); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{"/signin", "/health", "/api/upload", "/"} {
		for _, chunked := range []bool{false, true} {
			var reader io.Reader = bytes.NewReader(body.Bytes())
			if chunked {
				// no Content-Length, so only reading finds out how long it is
				reader = io.MultiReader(reader)
			}
			response, err := http.Post(server.URL+path, form.FormDataContentType(), reader)
			if err == nil {
				// a server that stops reading may also just close the connection
				_, _ = io.Copy(io.Discard, response.Body)
				_ = response.Body.Close()
				if !chunked && response.StatusCode != http.StatusRequestEntityTooLarge {
					t.Errorf("%s: status %d for a body over the limit, want %d", path, response.StatusCode, http.StatusRequestEntityTooLarge)
				}
			}
			left, err := os.ReadDir(temp)
			if err != nil {
				t.Fatal(err)
			}
			if len(left) != 0 {
				t.Fatalf("%s (chunked: %v): %d files left in the temporary directory", path, chunked, len(left))
			}
		}
	}
}

// The limit is per route: a sign-in form is cut off far below what the API
// may send, and the API still gets its largest message through to the handler.
func TestRequestBodiesAreLimitedPerRoute(t *testing.T) {
	var got int64
	handler := limitRequestBodies(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		got = n
		if err != nil {
			http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
		}
	}))

	for _, test := range []struct {
		path   string
		size   int
		length bool
		want   int
	}{
		{"/signin", maxOtherRequestBytes, true, http.StatusOK},
		{"/signin", maxOtherRequestBytes + 1, true, http.StatusRequestEntityTooLarge},
		{"/signin", maxOtherRequestBytes + 1, false, http.StatusRequestEntityTooLarge},
		{"/api/wgaccess.Devices/AddDevice", 1<<20 + 5, true, http.StatusOK},
		{"/api/wgaccess.Devices/AddDevice", maxAPIRequestBytes + 1, true, http.StatusRequestEntityTooLarge},
		{"/api/wgaccess.Devices/AddDevice", maxAPIRequestBytes + 1, false, http.StatusRequestEntityTooLarge},
		// not the API: the small limit
		{"/apix", maxOtherRequestBytes + 1, true, http.StatusRequestEntityTooLarge},
		{"//api/x", maxOtherRequestBytes + 1, true, http.StatusRequestEntityTooLarge},
	} {
		got = 0
		request := httptest.NewRequest(http.MethodPost, "http://server.test"+test.path, strings.NewReader(strings.Repeat("a", test.size)))
		if !test.length {
			request.ContentLength = -1
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if recorder.Code != test.want {
			t.Errorf("%s with %d bytes (length known: %v): status %d, want %d", test.path, test.size, test.length, recorder.Code, test.want)
		}
		if test.want == http.StatusOK && got != int64(test.size) {
			t.Errorf("%s: the handler read %d of %d bytes", test.path, got, test.size)
		}
	}
}
