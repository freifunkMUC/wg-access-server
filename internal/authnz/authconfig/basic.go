package authconfig

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/sirupsen/logrus"
	"github.com/tg123/go-htpasswd"
	"golang.org/x/crypto/bcrypt"

	"github.com/freifunkMUC/wg-access-server/internal/authnz/authruntime"
	"github.com/freifunkMUC/wg-access-server/internal/authnz/authsession"
	"github.com/freifunkMUC/wg-access-server/internal/authnz/authutil"
)

const BasicAuthProvider = "basic"

type BasicAuthConfig struct {
	// Users is a list of htpasswd encoded username:password pairs
	// supports BCrypt, Sha, Ssha, Md5
	// example: "htpasswd -nB <username>"
	// copy the result into your user's array
	Users []string `yaml:"users"`
}

func (c *BasicAuthConfig) Provider() *authruntime.Provider {
	// One throttle per provider, created once: Providers() is called when the
	// auth middleware is built and the result is kept for the process.
	throttle := newLoginThrottle()
	return &authruntime.Provider{
		Type: BasicAuthProvider,
		Name: BasicAuthProvider,
		Invoke: func(w http.ResponseWriter, r *http.Request, runtime *authruntime.ProviderRuntime) {
			basicAuthLogin(c, runtime, throttle)(w, r)
		},
	}
}

// secondFactorNotPossible is the answer for an account with a second factor.
const secondFactorNotPossible = "This account has a second factor, which basic auth cannot ask for. Sign in with the password form instead."

func basicAuthLogin(c *BasicAuthConfig, runtime *authruntime.ProviderRuntime, throttle *loginThrottle) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// accept standard basic auth challenges
		u, p, isBasic := r.BasicAuth()

		if !isBasic {
			// we'll handle form submissions and direct
			// browser challenges
			// the form posts them; in the URL they would end up in proxy
			// logs and the browser history
			u = r.PostFormValue("username")
			p = r.PostFormValue("password")
		}

		// A request without any credentials is the browser asking for the
		// challenge, not a failed attempt. A username or a password too
		// long to be anybody's is not kept, logged or hashed either.
		attempted := u != "" && len(u) <= maxUsernameLength && len(p) <= maxPasswordLength
		var ok bool
		var mark string
		if attempted {
			var err error
			ok, err = throttle.checkPassword(r.Context(), u, r.RemoteAddr, func() bool {
				mark = passwordMark(runtime, u)
				return checkCreds(c.Users, u, p, runtime)
			})
			if err != nil {
				if errors.Is(err, errTooManyChecks) {
					tooManyChecks(w)
					_, _ = fmt.Fprintln(w, tooManyChecksText)
				}
				return
			}
		}
		// Every way out of a right password returns, so reaching past this
		// block means the credentials were not right.
		if ok {
			// Basic auth has nowhere to ask for a second factor. Letting the
			// password alone in would make the second factor worthless for
			// everybody who can reach this provider.
			if runtime.TwoFactorRequired(u) {
				logrus.Warnf("Refused basic auth login for user '%s': the account has a second factor (remote address: %s)", u, r.RemoteAddr)
				if !isBasic {
					runtime.ShowBanner(w, r, authsession.Banner{
						Text:   secondFactorNotPossible,
						Intent: "danger",
					})
				} else {
					http.Error(w, secondFactorNotPossible, http.StatusForbidden)
				}
				return
			}

			if refuseUnmarked(r, u, mark) {
				http.Error(w, markUnreadText, http.StatusServiceUnavailable)
				return
			}
			throttle.recordSuccess(u)
			session := &authsession.AuthSession{
				Identity: &authsession.Identity{
					Provider: BasicAuthProvider,
					Subject:  u,
					Name:     u,
					Email:    "", // basic auth has no email
				},
			}
			err := runtime.SetSession(w, r, session)
			if err == nil {
				if passwordChangedSince(w, r, runtime, session, mark) {
					http.Error(w, passwordChangedText, http.StatusForbidden)
					return
				}
				runtime.Done(w, r)
				return
			}
			// As in simple auth: the password was right, so this is not a
			// credentials problem and saying so would send people looking
			// for the wrong thing.
			sessionNotStarted(w, r, err, "after the password")
			return
		}

		if attempted {
			logrus.Warnf("Failed login attempt for user '%s' (basic auth, remote address: %s)", u, r.RemoteAddr)
		}

		if !isBasic {
			runtime.ShowBanner(w, r, authsession.Banner{
				Text:   "Invalid username or password",
				Intent: "danger",
			})
		} else {
			// challenge browser
			w.Header().Set("WWW-Authenticate", `Basic realm="site"`)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprintln(w, "Unauthorized")
		}
	}
}

// dummyHash is what an unknown user is checked against, so that a wrong
// username costs the same bcrypt round as a wrong password does. Without it
// the response time tells an attacker which accounts exist. It is generated
// from a random password, so nothing can ever match it - and the result is
// discarded anyway.
var dummyHash = func() string {
	hash, err := bcrypt.GenerateFromPassword([]byte(authutil.RandomString(32)), bcrypt.DefaultCost)
	if err != nil {
		logrus.Error(fmt.Errorf("failed to prepare the login timing hash: %w", err))
		return ""
	}
	return string(hash)
}()

// checkCreds says whether the password is right for a user the configuration
// lists. The configuration decides who may sign in at all; a password the user
// set for themselves decides what their password is - unless an admin has
// changed the configured entry since, in which case theirs wins and the stored
// one is ignored. Without that an admin could hand out a password and never
// take it back.
func checkCreds(users []string, username string, password string, stored *ProviderRuntime) bool {
	for _, user := range users {
		if u, configured, ok := parsehtpassword(user); ok {
			if u != username {
				continue
			}
			hash, from, err := passwordOf(stored, username)
			if err != nil {
				// Not the configured entry instead: it may be the password
				// this user replaced. Nobody's password is right until the
				// storage says which one counts.
				logrus.Error(fmt.Errorf("failed to read the password of %q, refusing the sign-in: %w", username, err))
				checkhtpasswd(dummyHash, password)
				return false
			}
			if hash != "" && SameEntry(from, configured) {
				return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
			}
			return checkhtpasswd(configured, password)
		}
	}

	// no such user: spend the same time a real password check would
	checkhtpasswd(dummyHash, password)
	return false
}

// ProviderRuntime is named here rather than imported into every caller.
type ProviderRuntime = authruntime.ProviderRuntime

func passwordOf(runtime *ProviderRuntime, subject string) (string, string, error) {
	if runtime == nil {
		return "", "", nil
	}
	return runtime.Password(subject)
}

// PasswordMatches says whether a password matches a configured entry, in
// whichever htpasswd format it is written. It is how the sign-in checks a
// password, and the one place that decides it.
func PasswordMatches(entry string, password string) bool {
	return checkhtpasswd(entry, password)
}

// parsehtpassword splits an "username:hash" entry. An entry without a colon
// is not a credential at all, so it is rejected rather than indexed into.
func parsehtpassword(user string) (string, string, bool) {
	username, hash, ok := strings.Cut(user, ":")
	if !ok || username == "" || hash == "" {
		// not the entry itself: what follows the name may be a hash
		logrus.Warnf("ignoring a malformed user entry for %q: expected the htpasswd format 'username:hash'", username)
		return "", "", false
	}
	return username, hash, true
}

func checkhtpasswd(required string, given string) bool {
	// here as well: this is also how a signed-in user's password is checked
	if len(given) > maxPasswordLength {
		return false
	}
	if encoded, err := htpasswd.AcceptBcrypt(required); encoded != nil && err == nil {
		return encoded.MatchesPassword(given)
	}
	if encoded, err := htpasswd.AcceptSha(required); encoded != nil && err == nil {
		return encoded.MatchesPassword(given)
	}
	if encoded, err := htpasswd.AcceptSsha(required); encoded != nil && err == nil {
		return encoded.MatchesPassword(given)
	}
	if encoded, err := htpasswd.AcceptMd5(required); encoded != nil && err == nil {
		return encoded.MatchesPassword(given)
	}
	return false
}
