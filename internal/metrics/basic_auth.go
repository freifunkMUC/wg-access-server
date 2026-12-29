package metrics

import (
	"crypto/subtle"
	"net/http"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// passwordChecks bounds how many password hashes this endpoint computes at
// once. Its own, so that requests here cannot hold up the sign-in, and small:
// a scraper comes one request at a time.
var passwordChecks = make(chan struct{}, 2)

// maxCheckWait is how long a request waits for one of them.
var maxCheckWait = 10 * time.Second

// basicAuthHandler wraps h with HTTP Basic Auth using a bcrypt hashed password.
func basicAuthHandler(h http.Handler, realm, username, passwordHash string) http.Handler {
	challenge := func(w http.ResponseWriter) {
		w.Header().Set("WWW-Authenticate", "Basic realm=\""+realm+"\"")
		http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		// No credentials at all is a client asking for the challenge. There
		// is nothing to check, and no reason to compute a hash for it.
		if !ok {
			challenge(w)
			return
		}

		wait := time.NewTimer(maxCheckWait)
		defer wait.Stop()
		select {
		case passwordChecks <- struct{}{}:
		case <-r.Context().Done():
			return
		case <-wait.C:
			w.Header().Set("Retry-After", "10")
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
		// Both checks always run: stopping at a wrong username would skip
		// bcrypt, and the quicker answer would tell which usernames are right.
		userOK := subtle.ConstantTimeCompare([]byte(u), []byte(username)) == 1
		passwordOK := bcrypt.CompareHashAndPassword([]byte(passwordHash), []byte(p)) == nil
		<-passwordChecks
		if !userOK || !passwordOK {
			challenge(w)
			return
		}
		h.ServeHTTP(w, r)
	})
}
