package serve

import (
	"net/http"
	"strings"
)

// How much a request may carry. The API's largest message is bounded by the
// API itself (api.Router); everything else sends a sign-in form or a passkey
// answer of a few kilobytes, or no body at all.
const (
	maxAPIRequestBytes   = 1<<20 + 64<<10
	maxOtherRequestBytes = 64 << 10
)

// limitRequestBodies cuts every request body off at what its route can need.
// Without it a form is read up to net/http's 10 MB, and a multipart form is
// written to the disk in full and never removed.
func limitRequestBodies(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit := int64(maxOtherRequestBytes)
		// a path that is not the API's after cleaning only gets less
		if strings.HasPrefix(r.URL.Path, "/api/") {
			limit = maxAPIRequestBytes
		}
		if r.ContentLength > limit {
			http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next.ServeHTTP(w, r)
	})
}
