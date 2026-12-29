package authconfig

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// Requests sent at the same time wait as long as requests sent one after the
// other do.
func TestParallelLoginsAreDelayedLikeSequentialOnes(t *testing.T) {
	slept := recordSleeps(t)
	handler, _ := simpleAuthHandler(t, "alice", "s3cret")

	// as many as are let in at once; more would be refused
	requests := maxChecksPerTurn
	start := make(chan struct{})
	var group sync.WaitGroup
	for range requests {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			form := url.Values{"username": {"alice"}, "password": {"wrong"}}
			req := httptest.NewRequest(http.MethodPost, postURL, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			handler(httptest.NewRecorder(), req)
		}()
	}
	close(start)
	group.Wait()

	if len(*slept) != requests-1 {
		t.Fatalf("%d of %d parallel requests waited, want all but the first", len(*slept), requests)
	}
	for i, got := range *slept {
		want := min(loginThrottleBase<<i, loginThrottleMax)
		if got != want {
			t.Errorf("wait %d is %s, want %s", i, got, want)
		}
	}
}

func TestOtherClientsDoNotQueue(t *testing.T) {
	throttle := newLoginThrottle()
	turn, err := throttle.takeTurn(context.Background(), turnKey{"alice", clientKey("192.0.2.1:1000")})
	if err != nil {
		t.Fatal("no turn for the first request")
	}
	defer turn.release()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	good, err := throttle.checkPassword(ctx, "alice", "192.0.2.2:1000", func() bool { return true })
	if !good || err != nil {
		t.Errorf("a client at another address was held up: ok=%v err=%v", good, err)
	}
}

func TestClientGivingUpWhileQueued(t *testing.T) {
	throttle := newLoginThrottle()
	turn, _ := throttle.takeTurn(context.Background(), turnKey{"alice", clientKey("192.0.2.1:1")})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := throttle.checkPassword(ctx, "alice", "192.0.2.1:2", func() bool {
		t.Error("the password was checked out of turn")
		return false
	})
	if !errors.Is(err, errGivenUp) {
		t.Errorf("an abandoned request reports %v, want %v", err, errGivenUp)
	}

	turn.release()
	if len(throttle.turns) != 0 || len(throttle.clients)+len(throttle.waiting) != 0 || throttle.checks != 0 {
		t.Errorf("left behind: %d queue entries, %d clients, %d checks", len(throttle.turns), len(throttle.clients)+len(throttle.waiting), throttle.checks)
	}
}

func TestClientKey(t *testing.T) {
	for remote, want := range map[string]string{
		"192.0.2.1:4711":            "192.0.2.1",
		"192.0.2.1":                 "192.0.2.1",
		"[::ffff:192.0.2.1]:4711":   "192.0.2.1",
		"[2001:db8:1:2:3::4]:4711":  "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff:ffff::1": "2001:db8:1:2::/64",
		"not an address":            "not an address",
	} {
		if got := clientKey(remote); got != want {
			t.Errorf("clientKey(%q) = %q, want %q", remote, got, want)
		}
	}
}
