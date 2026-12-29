package authconfig

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// An MD5 entry hashes the password a thousand times over. A password as long
// as a request may be took seconds of it, for anybody who knew a username.
func TestAnOverlongPasswordIsNotHashed(t *testing.T) {
	// "secret", from openssl passwd -apr1
	const entry = "$apr1$abcdefgh$h9FWgUz3n9YxylKLlR5SQ/"
	if !checkhtpasswd(entry, "secret") {
		t.Fatal("the entry's own password does not match")
	}

	long := strings.Repeat("a", maxPasswordLength+1)
	if checkhtpasswd(entry, long) || PasswordMatches(entry, long) {
		t.Error("a password over the limit matches")
	}
	if checkhtpasswd(entry, strings.Repeat("a", maxPasswordLength)) {
		t.Error("a wrong password at the limit matches")
	}
	// hashing a megabyte takes about two seconds, refusing it none
	start := time.Now()
	checkhtpasswd(entry, strings.Repeat("a", 1<<20))
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Errorf("a password of a megabyte took %s: it was hashed", took)
	}

	handler, throttle := simpleAuthHandler(t, "alice", "s3cret")
	if code := postLogin(t, handler, "alice", long).Code; code != http.StatusForbidden {
		t.Errorf("simple auth: status %d, want %d", code, http.StatusForbidden)
	}
	if got := throttle.failures("alice"); got != 0 {
		t.Errorf("simple auth: %d failures counted, want none: the password was not checked", got)
	}

	basicThrottle := newLoginThrottle()
	basic := basicAuthLogin(&BasicAuthConfig{Users: []string{"alice:" + entry}}, runtimeWith(nil), basicThrottle)
	request := httptest.NewRequest(http.MethodGet, "/signin/0", nil)
	request.SetBasicAuth("alice", long)
	recorder := httptest.NewRecorder()
	basic(recorder, request)
	if recorder.Code != http.StatusUnauthorized {
		t.Errorf("basic auth: status %d, want %d", recorder.Code, http.StatusUnauthorized)
	}
	if got := basicThrottle.failures("alice"); got != 0 {
		t.Errorf("basic auth: %d failures counted, want none", got)
	}
}
