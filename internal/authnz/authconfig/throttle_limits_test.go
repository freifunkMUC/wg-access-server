package authconfig

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"
)

// holdTurns takes n turns for one username and client address that are only
// given back at the end of the test: one being checked, the others queued.
func holdTurns(t *testing.T, throttle *loginThrottle, key turnKey, n int) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	first, err := throttle.takeTurn(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	for range n - 1 {
		go func() {
			if turn, err := throttle.takeTurn(ctx, key); err == nil {
				turn.release()
			}
			done <- struct{}{}
		}()
	}
	waitFor(t, func() bool {
		throttle.mu.Lock()
		defer throttle.mu.Unlock()
		return throttle.turns[key].users == n
	})
	t.Cleanup(func() {
		cancel()
		for range n - 1 {
			<-done
		}
		first.release()
	})
}

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	for range 1000 {
		if condition() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("timed out waiting for the requests to queue")
}

func unchecked(t *testing.T) func() bool {
	return func() bool {
		t.Error("the password of a refused request was checked")
		return true
	}
}

// Whoever sends more requests than may wait gets them back unchecked: no
// guess, no failure counted, and nobody behind them waits for those.
func TestARequestBeyondTheQueueIsRefusedUnchecked(t *testing.T) {
	throttle := newLoginThrottle()
	throttle.recordFailure("alice")
	holdTurns(t, throttle, turnKey{"alice", clientKey("192.0.2.1:1")}, maxChecksPerTurn)

	_, err := throttle.checkPassword(context.Background(), "alice", "192.0.2.1:2", unchecked(t))
	if !errors.Is(err, errTooManyChecks) {
		t.Errorf("a request beyond the queue: %v, want %v", err, errTooManyChecks)
	}
	if got := throttle.failures("alice"); got != 1 {
		t.Errorf("%d failures after a refused request, want the 1 from before", got)
	}

	// the owner at another address is not held up by any of it
	recordSleeps(t)
	ok, err := throttle.checkPassword(context.Background(), "alice", "192.0.2.2:1", func() bool { return true })
	if !ok || err != nil {
		t.Errorf("another address was refused as well: ok=%v err=%v", ok, err)
	}
}

// Usernames do not queue behind each other, so one address is counted over
// all of them.
func TestOneClientAddressIsLimitedOverAllUsernames(t *testing.T) {
	throttle := newLoginThrottle()
	for i := range maxChecksPerClient {
		turn, err := throttle.takeTurn(context.Background(), turnKey{fmt.Sprintf("user%d", i), clientKey("192.0.2.1:1")})
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		defer turn.release()
	}

	_, err := throttle.checkPassword(context.Background(), "somebody", "192.0.2.1:1", unchecked(t))
	if !errors.Is(err, errTooManyChecks) {
		t.Errorf("one request more from the same address: %v, want %v", err, errTooManyChecks)
	}
	ok, err := throttle.checkPassword(context.Background(), "somebody", "192.0.2.2:1", func() bool { return true })
	if !ok || err != nil {
		t.Errorf("another address was refused as well: ok=%v err=%v", ok, err)
	}
}

func TestWaitingRequestsAreLimitedInTotal(t *testing.T) {
	previous := maxChecks
	maxChecks = 2
	t.Cleanup(func() { maxChecks = previous })

	throttle := newLoginThrottle()
	for i := range maxChecks {
		turn, err := throttle.takeTurn(context.Background(), turnKey{"alice", clientKey(fmt.Sprintf("192.0.2.%d:1", i))})
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		defer turn.release()
	}
	_, err := throttle.checkPassword(context.Background(), "bob", "198.51.100.1:1", unchecked(t))
	if !errors.Is(err, errTooManyChecks) {
		t.Errorf("one request more: %v, want %v", err, errTooManyChecks)
	}
}

// occupyPasswordChecks takes every slot for computing a hash until the end of
// the test.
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

// A client that went away is not worth a hash: its request used to be
// checked all the same, in front of everybody still waiting.
func TestAnAbandonedRequestIsNotChecked(t *testing.T) {
	throttle := newLoginThrottle()

	// while waiting for a free slot
	occupyPasswordChecks(t)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel)
	if _, err := throttle.checkPassword(ctx, "alice", "192.0.2.1:1", unchecked(t)); !errors.Is(err, errGivenUp) {
		t.Errorf("given up while waiting for a slot: %v, want %v", err, errGivenUp)
	}

	// and during the delay after a failure, which then is no way around it
	throttle.recordFailure("bob")
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if _, err := throttle.checkPassword(ctx, "bob", "192.0.2.1:1", unchecked(t)); !errors.Is(err, errGivenUp) {
		t.Errorf("given up during the delay: %v, want %v", err, errGivenUp)
	}
	if got := throttle.failures("bob"); got != 1 {
		t.Errorf("%d failures after an abandoned request, want the 1 from before", got)
	}
	if len(throttle.turns) != 0 || len(throttle.clients)+len(throttle.waiting) != 0 || throttle.checks != 0 {
		t.Errorf("left behind: %d queue entries, %d clients, %d checks", len(throttle.turns), len(throttle.clients)+len(throttle.waiting), throttle.checks)
	}
}

// A request does not wait forever, whether or not its client is still there.
func TestARequestWaitingTooLongIsRefused(t *testing.T) {
	previous := maxCheckWait
	maxCheckWait = 20 * time.Millisecond
	t.Cleanup(func() { maxCheckWait = previous })

	throttle := newLoginThrottle()
	occupyPasswordChecks(t)
	_, err := throttle.checkPassword(context.Background(), "alice", "192.0.2.1:1", unchecked(t))
	if !errors.Is(err, errTooManyChecks) {
		t.Errorf("after the longest wait: %v, want %v", err, errTooManyChecks)
	}
}

// What the person sees: a status that says to come back, not a wrong
// password.
func TestARefusedLoginIsAnsweredWithTooManyRequests(t *testing.T) {
	handler, throttle := simpleAuthHandler(t, "alice", "s3cret")
	holdTurns(t, throttle, turnKey{"alice", clientKey("192.0.2.1:1234")}, maxChecksPerTurn)

	// httptest requests come from 192.0.2.1:1234
	response := postLogin(t, handler, "alice", "s3cret")
	if response.Code != http.StatusTooManyRequests {
		t.Errorf("status %d, want %d", response.Code, http.StatusTooManyRequests)
	}
	if response.Header().Get("Retry-After") == "" {
		t.Error("no Retry-After header")
	}
	if len(response.Result().Cookies()) != 0 {
		t.Error("a refused login set a cookie")
	}
	if got := throttle.failures("alice"); got != 0 {
		t.Errorf("%d failures counted for a refused login", got)
	}
}
