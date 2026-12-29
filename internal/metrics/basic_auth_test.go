package metrics

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func basicAuthServer(t *testing.T) (http.Handler, string) {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost+2)
	if err != nil {
		t.Fatal(err)
	}
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	return basicAuthHandler(ok, "metrics", "prometheus", string(hash)), string(hash)
}

func requestAs(h http.Handler, user, password string) int {
	r := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	r.SetBasicAuth(user, password)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

func TestBasicAuth(t *testing.T) {
	h, _ := basicAuthServer(t)
	for _, tc := range []struct {
		user, password string
		want           int
	}{
		{"prometheus", "secret", http.StatusOK},
		{"prometheus", "wrong", http.StatusUnauthorized},
		{"wrong", "secret", http.StatusUnauthorized},
	} {
		if got := requestAs(h, tc.user, tc.password); got != tc.want {
			t.Errorf("%s/%s: status %d, want %d", tc.user, tc.password, got, tc.want)
		}
	}
}

// A wrong username has to take as long as a wrong password. If it skipped
// bcrypt, the answer would come a few milliseconds early and tell an
// attacker which usernames exist.
func TestBasicAuthTakesAsLongForAWrongUsername(t *testing.T) {
	h, _ := basicAuthServer(t)
	median := func(user, password string) time.Duration {
		var runs []time.Duration
		for range 5 {
			start := time.Now()
			requestAs(h, user, password)
			runs = append(runs, time.Since(start))
		}
		sort.Slice(runs, func(i, j int) bool { return runs[i] < runs[j] })
		return runs[len(runs)/2]
	}

	wrongPassword := median("prometheus", "wrong")
	wrongUser := median("nobody", "wrong")
	// bcrypt takes milliseconds, a string comparison microseconds: a third is
	// far from both, whatever else the machine is doing.
	if wrongUser < wrongPassword/3 {
		t.Errorf("a wrong username is answered in %s, a wrong password in %s", wrongUser, wrongPassword)
	}
}

// occupyPasswordChecks takes every slot for computing a hash until the end of
// the test, as requests being checked would.
func occupyPasswordChecks(t *testing.T) {
	t.Helper()
	for range cap(passwordChecks) {
		passwordChecks <- struct{}{}
	}
	t.Cleanup(func() {
		for range cap(passwordChecks) {
			<-passwordChecks
		}
	})
}

// Every request used to cost a hash, with or without credentials and however
// many came at once.
func TestBasicAuthBoundsItsPasswordChecks(t *testing.T) {
	previous := maxCheckWait
	maxCheckWait = 20 * time.Millisecond
	t.Cleanup(func() { maxCheckWait = previous })
	handler, _ := basicAuthServer(t)
	occupyPasswordChecks(t)

	// a request without credentials gets the challenge without waiting
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if recorder.Code != http.StatusUnauthorized || recorder.Header().Get("WWW-Authenticate") == "" {
		t.Errorf("no credentials: status %d, challenge %q", recorder.Code, recorder.Header().Get("WWW-Authenticate"))
	}

	// one with credentials waits its turn, and is not let in unchecked
	request := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	request.SetBasicAuth("prometheus", "anything")
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusServiceUnavailable {
		t.Errorf("all checks busy: status %d, want %d", recorder.Code, http.StatusServiceUnavailable)
	}

	// and one whose client went away is not checked at all
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	request = httptest.NewRequest(http.MethodGet, "/metrics", nil).WithContext(ctx)
	request.SetBasicAuth("prometheus", "anything")
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Body.Len() != 0 {
		t.Errorf("an abandoned request was answered: %q", recorder.Body.String())
	}
}
