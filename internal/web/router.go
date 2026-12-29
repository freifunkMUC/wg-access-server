// Package web serves the web UI and holds what the HTTP servers are built
// from: the middleware, the health endpoint and the TLS certificates.
package web

import (
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/gorilla/mux"
	"github.com/sirupsen/logrus"
)

func Router() *mux.Router {
	staticFiles, err := filepath.Abs("website/build")
	if err != nil {
		logrus.Fatal(fmt.Errorf("failed to create absolute path to website static files: %w", err))
	}
	return routerFor(staticFiles)
}

func routerFor(staticFiles string) *mux.Router {
	router := mux.NewRouter()

	if _, err := os.Stat(staticFiles); os.IsNotExist(err) {
		// if the static files directory doesn't exist
		// then proxy to a local webpack development server
		// i.e. we're developing wg-access-server locally
		logrus.Info("Missing ./website/build - will reverse proxy to website dev server")
		u, _ := url.Parse("http://localhost:3000")
		router.NotFoundHandler = httputil.NewSingleHostReverseProxy(u)
	} else {
		// if the static files directory exists then
		// handle static file requests.
		// the react app handles routing so we also
		// add a catch-all route to serve the react index page.
		logrus.Info("Serving website from ./website/build")
		// The page is the same file for everybody, but what it shows once it
		// runs is not: a browser that keeps the document keeps it as it was
		// left, and Back after signing out brought the signed-in page back
		// with everything on it. The scripts and styles stay cacheable.
		page := func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			http.ServeFile(w, r, filepath.Join(staticFiles, "index.html"))
		}
		router.Path("/").HandlerFunc(page)
		router.PathPrefix("/").Handler(
			FileServerWith404(
				http.Dir(staticFiles),
				func(w http.ResponseWriter, r *http.Request) bool {
					page(w, r)
					return false
				},
			),
		)
	}
	return router
}

// credit: https://gist.github.com/lummie/91cd1c18b2e32fa9f316862221a6fd5c
type FSHandler404 = func(w http.ResponseWriter, r *http.Request) (doDefaultFileServe bool)

// credit: https://gist.github.com/lummie/91cd1c18b2e32fa9f316862221a6fd5c
func FileServerWith404(root http.FileSystem, handler404 FSHandler404) http.Handler {
	fs := http.FileServer(root)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		//make sure the url path starts with /
		upath := r.URL.Path
		if !strings.HasPrefix(upath, "/") {
			upath = "/" + upath
			r.URL.Path = upath
		}
		upath = path.Clean(upath)

		// attempt to open the file via the http.FileSystem
		f, err := root.Open(upath)
		if err != nil {
			if os.IsNotExist(err) {
				// call handler
				if handler404 != nil {
					doDefault := handler404(w, r)
					if !doDefault {
						return
					}
				}
			}
		}

		// close if successfully opened
		if err == nil {
			err = f.Close()
			if err != nil {
				logrus.Error(fmt.Errorf("failed to close file: %w", err))
			}
		}

		// default serve
		fs.ServeHTTP(w, r)
	})
}
