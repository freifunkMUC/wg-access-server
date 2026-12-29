package web

import (
	"fmt"
	"net/http"
	"runtime/debug"
	"strings"

	"github.com/freifunkMUC/wg-access-server/internal/traces"
)

// contentSecurityPolicy keeps the browser from loading anything this server
// did not send. The web UI bundles its scripts, and the only thing it cannot
// do without is inline styles: MUI generates them at runtime and the login
// pages carry a <style> block. imageOrigins are the exception the operator
// configured: where profile pictures may come from.
func contentSecurityPolicy(imageOrigins []string) string {
	images := strings.Join(append([]string{"'self'", "data:"}, imageOrigins...), " ")
	return "default-src 'self'; " +
		"script-src 'self'; " +
		"style-src 'self' 'unsafe-inline'; " +
		"img-src " + images + "; " +
		"connect-src 'self'; " +
		"font-src 'self'; " +
		"base-uri 'none'; " +
		"form-action 'self'; " +
		"frame-ancestors 'none'"
}

// SecurityHeadersMiddleware sets the response headers that limit what a
// browser does with the web UI: no framing, no content sniffing, no referrer
// to wherever a client configuration was shared, and nothing loaded from
// another origin, apart from images from imageOrigins. Those end up in the
// header as they are, so they have to be validated origins.
func SecurityHeadersMiddleware(imageOrigins ...string) func(http.Handler) http.Handler {
	policy := contentSecurityPolicy(imageOrigins)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			header := w.Header()
			header.Set("X-Content-Type-Options", "nosniff")
			header.Set("X-Frame-Options", "DENY")
			// Not no-referrer: with it a browser sends "Origin: null" with
			// every form, and over plain HTTP the cross-origin check has
			// nothing else to go by and refused the sign-in.
			header.Set("Referrer-Policy", "same-origin")
			header.Set("Content-Security-Policy", policy)

			// Only over TLS: a browser ignores the header on a plain HTTP
			// response anyway, and the web UI may be served over HTTP on purpose.
			// Behind a TLS terminating proxy the proxy sets this header.
			if r.TLS != nil {
				header.Set("Strict-Transport-Security", "max-age=31536000")
			}

			next.ServeHTTP(w, r)
		})
	}
}

func TracesMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(traces.WithTraceID(r.Context())))
	})
}

func RecoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if err := recover(); err != nil {
				traces.Logger(r.Context()).
					WithField("stack", string(debug.Stack())).
					Error(err)
				w.WriteHeader(500)
				_, _ = fmt.Fprintf(w, "server error\ntrace = %s\n", traces.TraceID(r.Context()))
			}
		}()
		next.ServeHTTP(w, r)
	})
}
