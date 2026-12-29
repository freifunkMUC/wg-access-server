package authconfig

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/sirupsen/logrus"
)

// Login throttling slows down password guessing without ever locking anyone
// out. A failed attempt makes the next attempt for that username wait, and the
// wait doubles with every further failure up to a cap.
//
// A delay rather than a lockout, and keyed by username rather than by client
// address, is a deliberate choice:
//
//   - A lockout after N failures lets anyone keep the admin account locked by
//     failing to log in on purpose.
//   - Failures are not counted per client address: whoever changes addresses
//     would start over, and behind a reverse proxy without trustedProxies
//     every user shares one address anyway.
//
// The delay only holds if attempts cannot overlap, so one client address gets
// one password check per username at a time and further ones queue behind it.
// Addresses do not queue behind each other: somebody guessing from one address
// does not hold up the account's owner at another one. The number of password
// hashes computed at once is bounded for the whole process.
//
// How many requests may wait is bounded as well - per username and client
// address, per client address and in total - and a request beyond that is
// refused without its password being looked at. That costs nobody a guess and
// counts as no failure, so it neither shortens the delay nor locks anybody
// out for longer than the requests in front of them take.
//
// The throttle lives in the process, so several replicas each keep their own
// counters - an attacker spreading attempts over replicas gets the delay
// divided by their number, which still leaves password hashing (bcrypt) as the
// per-attempt cost.
var (
	// loginThrottleBase is the wait after the first failed attempt.
	loginThrottleBase = 250 * time.Millisecond
	// loginThrottleMax caps the wait, so a user who mistyped their password a
	// few times is not locked out for minutes.
	loginThrottleMax = 10 * time.Second
	// loginThrottleReset drops the counter of a username that has not been
	// tried for this long.
	loginThrottleReset = 15 * time.Minute
	// loginThrottleSize bounds how many usernames are tracked. Usernames come
	// from whoever is knocking, so the map needs a limit; the least recently
	// used entry is dropped.
	loginThrottleSize = 4096

	// maxSecondFactorFailures is how many wrong codes or passkeys an account
	// gets before the second step is refused for secondFactorLockout.
	maxSecondFactorFailures = 10
	// secondFactorLockout is how long the second step stays refused, counted
	// from the last wrong answer.
	secondFactorLockout = 15 * time.Minute

	// passwordChecks bounds how many password hashes are computed at once.
	passwordChecks = make(chan struct{}, runtime.GOMAXPROCS(0))

	// maxChecksPerTurn is how many requests for one username from one client
	// address are let in: the one being checked and those queued behind it.
	// Three of them wait 30 seconds at the longest delay, which is as long as
	// the account's owner is held up by somebody at their own address.
	maxChecksPerTurn = 3
	// maxChecksPerClient is the same for one client address over all
	// usernames, which never queue behind each other.
	maxChecksPerClient = 8
	// maxChecks bounds the requests waiting in the whole process, and with
	// them the memory their forms take.
	maxChecks = 256
	// maxCheckWait is how long a request waits for its password check before
	// it is refused, so that a connection nobody reads from frees its place.
	maxCheckWait = time.Minute
	// refusedLogInterval spaces the log lines about refused requests, which
	// would otherwise be as many as somebody cares to send.
	refusedLogInterval = time.Minute

	// sleep waits for the delay, or until the request is given up, and says
	// whether the delay has passed. Replaced in tests.
	sleep = func(ctx context.Context, delay time.Duration) bool {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
			return true
		case <-ctx.Done():
			return false
		}
	}
)

var (
	// errGivenUp: the client went away before its password was checked.
	errGivenUp = errors.New("the client gave up waiting for the password check")
	// errTooManyChecks: too many requests were waiting already, or this one
	// waited too long. The password was not checked.
	errTooManyChecks = errors.New("too many sign-in attempts at once")
)

// maxUsernameLength is longer than any username worth configuring. A longer
// one cannot be right, and would otherwise be kept by the throttle and
// written to the log in full - a form field can hold megabytes.
const maxUsernameLength = 256

// maxPasswordLength is longer than any password somebody types or a manager
// generates. Some htpasswd formats hash the password a thousand times over,
// which takes seconds for one that fills a request.
const maxPasswordLength = 1024

type attempts struct {
	failures int
	last     time.Time
}

// loginThrottle tracks failed login attempts per username.
type loginThrottle struct {
	// mu guards the records in cache, which the cache hands out by pointer.
	mu    sync.Mutex
	cache *lru.Cache[string, *attempts]

	// secondFactor counts wrong answers to the second step. The delay above
	// is not enough there: whoever has the password can send guesses in
	// parallel and reset the delay with the password, and six digits are only
	// a million guesses. A hard limit is fine for this step, where it cannot
	// lock anybody out who does not know the password.
	secondFactor map[string]*attempts

	// turns holds an entry per username and client address with a password
	// check running or queued. Guarded by mu.
	turns map[turnKey]*turn
	// clients counts the same requests per client address, checks all of
	// them. Guarded by mu.
	clients map[string]int
	checks  int

	// refused counts the requests refused since the last log line about
	// them. Guarded by mu.
	refused       int
	refusedLogged time.Time
}

type turnKey struct{ username, client string }

type turn struct {
	// busy has room for one; blocked senders are served in order of arrival.
	busy  chan struct{}
	users int
}

func newLoginThrottle() *loginThrottle {
	cache, err := lru.New[string, *attempts](loginThrottleSize)
	if err != nil {
		// only returned for a size <= 0, which is a constant here
		logrus.Error(err)
		cache = nil
	}
	return &loginThrottle{cache: cache, secondFactor: map[string]*attempts{}, turns: map[turnKey]*turn{}, clients: map[string]int{}}
}

// checkPassword runs verify for username once it is this request's turn and
// the delay for the earlier failures has passed, and counts a failure. With an
// error verify did not run: the client gave up (errGivenUp), or too many
// requests were waiting (errTooManyChecks).
func (t *loginThrottle) checkPassword(ctx context.Context, username, remoteAddr string, verify func() bool) (ok bool, err error) {
	waiting, cancel := context.WithTimeout(ctx, maxCheckWait)
	defer cancel()
	// which of the two ended the wait decides whether anybody is left to answer
	gaveUp := func() error {
		if ctx.Err() != nil {
			return errGivenUp
		}
		t.logRefused(username, remoteAddr)
		return errTooManyChecks
	}

	release, err := t.takeTurn(waiting, turnKey{username, clientKey(remoteAddr)})
	if errors.Is(err, errTooManyChecks) {
		t.logRefused(username, remoteAddr)
		return false, err
	}
	if err != nil {
		return false, gaveUp()
	}
	// the failure has to be counted before the next request gets its turn
	defer release()

	if !t.wait(waiting, username) {
		return false, gaveUp()
	}

	select {
	case passwordChecks <- struct{}{}:
	case <-waiting.Done():
		return false, gaveUp()
	}
	defer func() { <-passwordChecks }()
	if ok = verify(); !ok {
		t.recordFailure(username)
	}
	return ok, nil
}

// takeTurn waits until no other request of this username and client address
// is being checked. It refuses with errTooManyChecks when enough of them are
// waiting already, and returns the context's error when that ends first.
func (t *loginThrottle) takeTurn(ctx context.Context, key turnKey) (release func(), err error) {
	t.mu.Lock()
	entry, found := t.turns[key]
	if (found && entry.users >= maxChecksPerTurn) || t.clients[key.client] >= maxChecksPerClient || t.checks >= maxChecks {
		t.mu.Unlock()
		return nil, errTooManyChecks
	}
	if !found {
		entry = &turn{busy: make(chan struct{}, 1)}
		t.turns[key] = entry
	}
	entry.users++
	t.clients[key.client]++
	t.checks++
	t.mu.Unlock()

	leave := func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		if entry.users--; entry.users == 0 {
			delete(t.turns, key)
		}
		if t.clients[key.client]--; t.clients[key.client] == 0 {
			delete(t.clients, key.client)
		}
		t.checks--
	}

	select {
	case entry.busy <- struct{}{}:
		return func() {
			<-entry.busy
			leave()
		}, nil
	case <-ctx.Done():
		leave()
		return nil, ctx.Err()
	}
}

// logRefused says that requests are being refused, once in a while and with
// how many it were.
func (t *loginThrottle) logRefused(username, remoteAddr string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.refused++
	if time.Since(t.refusedLogged) < refusedLogInterval {
		return
	}
	logrus.Warnf("Refused %d login attempts without checking them: too many at once (the last one for user '%s', remote address: %s)",
		t.refused, username, remoteAddr)
	t.refused = 0
	t.refusedLogged = time.Now()
}

// clientKey is what one client is taken to be: its IPv4 address, or its IPv6
// /64, which one host can pick addresses from freely.
func clientKey(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	addr = addr.Unmap()
	if addr.Is6() {
		if prefix, err := addr.Prefix(64); err == nil {
			return prefix.String()
		}
	}
	return addr.String()
}

// beginSecondFactor reserves an attempt at the second step for username, or
// says that there are none left. The attempt counts as wrong until
// secondFactorSucceeded says otherwise, so that parallel requests cannot get
// past the limit.
func (t *loginThrottle) beginSecondFactor(username string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	record, found := t.secondFactor[username]
	if !found || time.Since(record.last) > secondFactorLockout {
		record = &attempts{}
		t.secondFactor[username] = record
	}
	if record.failures >= maxSecondFactorFailures {
		return false
	}
	record.failures++
	record.last = time.Now()
	return true
}

// secondFactorSucceeded forgets the wrong answers of username.
func (t *loginThrottle) secondFactorSucceeded(username string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.secondFactor, username)
}

// wait blocks for as long as the previous failures for this username demand.
// It is called before the credentials are checked, so a caller cannot tell
// from the timing whether the username exists. It returns false if the
// request ended first: nothing may be checked then, or giving up early would
// be a way around the delay.
func (t *loginThrottle) wait(ctx context.Context, username string) bool {
	if delay := t.delay(username); delay > 0 {
		logrus.Warnf("Delaying login attempt for user '%s' by %s after %d failed attempts", username, delay, t.failures(username))
		return sleep(ctx, delay)
	}
	return true
}

func (t *loginThrottle) delay(username string) time.Duration {
	failures := t.failures(username)
	if failures == 0 {
		return 0
	}

	delay := loginThrottleBase
	for i := 1; i < failures; i++ {
		delay *= 2
		if delay >= loginThrottleMax {
			return loginThrottleMax
		}
	}
	return delay
}

func (t *loginThrottle) failures(username string) int {
	if t.cache == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	record, found := t.cache.Get(username)
	if !found {
		return 0
	}
	if time.Since(record.last) > loginThrottleReset {
		t.cache.Remove(username)
		return 0
	}
	return record.failures
}

func (t *loginThrottle) recordFailure(username string) {
	if t.cache == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	record, found := t.cache.Get(username)
	if !found || time.Since(record.last) > loginThrottleReset {
		record = &attempts{}
	}
	record.failures++
	record.last = time.Now()
	t.cache.Add(username, record)
}

func (t *loginThrottle) recordSuccess(username string) {
	if t.cache == nil {
		return
	}
	t.cache.Remove(username)
}

// tooManyChecksText is what somebody reads whose sign-in was not looked at.
const tooManyChecksText = "Too many sign-in attempts at once. Try again in a moment."

// tooManyChecks starts the answer to a request refused with errTooManyChecks.
func tooManyChecks(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "10")
	w.WriteHeader(http.StatusTooManyRequests)
}
