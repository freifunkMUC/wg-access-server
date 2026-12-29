package authconfig

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	logtest "github.com/sirupsen/logrus/hooks/test"
)

// holdDelays makes every delay last until the returned function is called,
// or until its request is given up.
func holdDelays(t *testing.T) (release func()) {
	t.Helper()
	held := make(chan struct{})
	previous := sleep
	sleep = func(ctx context.Context, _ time.Duration) bool {
		select {
		case <-held:
			return true
		case <-ctx.Done():
			return false
		}
	}
	t.Cleanup(func() { sleep = previous })
	return func() { close(held) }
}

// delayedGuesses sends n guesses from the address of the test requests, each
// for a username of its own that failed before, and waits until all of them
// sit in their delay. The returned function waits for their answers.
func delayedGuesses(t *testing.T, throttle *loginThrottle, handler http.HandlerFunc, n int) (answers func() []int) {
	t.Helper()
	codes := make(chan int, n)
	for i := range n {
		name := fmt.Sprintf("guess-%d", i)
		throttle.recordFailure(name)
		go func() { codes <- postLogin(t, handler, name, "wrong").Code }()
	}
	waitFor(t, func() bool {
		throttle.mu.Lock()
		defer throttle.mu.Unlock()
		return throttle.checks == n
	})
	return func() []int {
		got := make([]int, 0, n)
		for range n {
			got = append(got, <-codes)
		}
		return got
	}
}

// Behind a reverse proxy that is not listed, or behind one NAT, everybody has
// the same address. Guesses sitting in their delay used to hold the places of
// that address for up to ten seconds each, so that a handful of them kept
// everybody from signing in, right password or not.
func TestDelayedGuessesDoNotKeepOutTheRightPassword(t *testing.T) {
	release := holdDelays(t)
	runtime, browserSessions, users, _ := overlapRuntime(t, 0)
	throttle := newLoginThrottle()
	handler := simpleAuthPostEndpoint(&SimpleAuthConfig{Users: users}, runtime, throttle)

	answers := delayedGuesses(t, throttle, handler, maxWaitingPerClient)

	// none of them is at its password check, so none holds a place there
	throttle.mu.Lock()
	atTheCheck, heldBack := len(throttle.clients), throttle.waiting[clientKey("192.0.2.1:1234")]
	throttle.mu.Unlock()
	if atTheCheck != 0 || heldBack != maxWaitingPerClient {
		t.Errorf("%d addresses at the check and %d requests held back, want 0 and %d", atTheCheck, heldBack, maxWaitingPerClient)
	}

	response := postLogin(t, handler, "alice", "the-old-one")
	if response.Code == http.StatusTooManyRequests || sessionsOf(t, browserSessions, "alice") != 1 {
		t.Errorf("the right password from the same address: status %d and %d sessions, want a sign-in",
			response.Code, sessionsOf(t, browserSessions, "alice"))
	}

	release()
	for _, code := range answers() {
		if code == http.StatusTooManyRequests {
			t.Error("a guess that was let in was refused after its delay")
		}
	}
	throttle.mu.Lock()
	defer throttle.mu.Unlock()
	if len(throttle.turns) != 0 || len(throttle.clients)+len(throttle.waiting) != 0 || throttle.checks != 0 {
		t.Errorf("left behind: %d queue entries, %d clients, %d checks", len(throttle.turns), len(throttle.clients)+len(throttle.waiting), throttle.checks)
	}
}

// The requests held back are bounded too, per address: one more is refused
// unchecked. The log then says what to do if that address is a proxy - once,
// not for every request.
func TestRequestsHeldBackAreLimitedPerClientAddress(t *testing.T) {
	release := holdDelays(t)
	hook := logtest.NewGlobal()
	defer hook.Reset()
	hints := func() (n int) {
		for _, entry := range hook.AllEntries() {
			if strings.Contains(entry.Message, "trustedProxies") {
				n++
			}
		}
		return n
	}

	runtime, _, users, _ := overlapRuntime(t, 0)
	throttle := newLoginThrottle()
	handler := simpleAuthPostEndpoint(&SimpleAuthConfig{Users: users}, runtime, throttle)
	answers := delayedGuesses(t, throttle, handler, maxWaitingPerClient)

	for range 3 {
		throttle.recordFailure("one-more")
		_, err := throttle.checkPassword(context.Background(), "one-more", "192.0.2.1:1234", unchecked(t))
		if !errors.Is(err, errTooManyChecks) {
			t.Errorf("one more request to hold back: %v, want %v", err, errTooManyChecks)
		}
	}
	if got := hints(); got != 1 {
		t.Errorf("%d hints about trustedProxies in the log, want 1", got)
	}

	// another address has places of its own
	ok, err := throttle.checkPassword(context.Background(), "somebody-else", "192.0.2.2:1", func() bool { return true })
	if !ok || err != nil {
		t.Errorf("another address was refused as well: ok=%v err=%v", ok, err)
	}

	release()
	answers()
}

// A request queued behind one that sits in its delay waits as long, and is
// counted with it - not among the requests at their check.
func TestARequestQueuedBehindADelayHoldsNoPlaceAtTheCheck(t *testing.T) {
	throttle := newLoginThrottle()
	throttle.recordFailure("alice")
	key := turnKey{"alice", clientKey("192.0.2.1:1")}
	holdTurns(t, throttle, key, maxChecksPerTurn)

	throttle.mu.Lock()
	defer throttle.mu.Unlock()
	if len(throttle.clients) != 0 || throttle.waiting[key.client] != maxChecksPerTurn {
		t.Errorf("%d addresses at the check and %d requests held back, want 0 and %d",
			len(throttle.clients), throttle.waiting[key.client], maxChecksPerTurn)
	}
}
