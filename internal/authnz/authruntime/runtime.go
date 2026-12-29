package authruntime

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/freifunkMUC/wg-access-server/internal/authnz/authsession"
	"github.com/freifunkMUC/wg-access-server/internal/traces"

	"github.com/gorilla/mux"
	"github.com/gorilla/sessions"
	"github.com/sirupsen/logrus"
)

type Provider struct {
	Type           string
	Name           string
	Invoke         func(http.ResponseWriter, *http.Request, *ProviderRuntime)
	RegisterRoutes func(*mux.Router, *ProviderRuntime) error
	Branding       ProviderBranding
}

type ProviderBranding struct {
	Background string `yaml:"background"`
	Color      string `yaml:"color"`
	Icon       string `yaml:"icon"`
}

// Passwords is where a password somebody set for themselves is looked up.
// Only the built-in providers have one; for everybody else the password
// belongs to their identity provider.
type Passwords interface {
	// UserPassword returns the stored bcrypt hash and the configured entry
	// that was in effect when it was set. Both empty means the user has set
	// no password of their own - which is the normal case. An error means
	// that this could not be found out, which is not the same.
	UserPassword(subject string) (hash string, from string, err error)
}

// TwoFactor is the second factor of the built-in sign-in. Nil when nothing
// keeps one, which is a server where a right password is the whole login.
type TwoFactor interface {
	// Enabled says whether this person is asked for a second factor at all.
	Enabled(subject string) bool
	// CodesEnabled says whether an authenticator app is one of them, so that
	// a code field is only shown to somebody who can fill it in.
	CodesEnabled(subject string) bool
	// Check says whether a code is theirs - from their app, or one of their
	// recovery codes, which it uses up.
	Check(subject string, code string) bool
}

// Passkeys is the other second factor: a credential the browser holds, bound
// to this site. Nil when nothing keeps one.
type Passkeys interface {
	// Has says whether this person can sign in with a passkey.
	Has(subject string) bool
	// BeginLogin returns the options the browser needs, as JSON.
	BeginLogin(r *http.Request, subject string) (json.RawMessage, error)
	// FinishLogin says whether the browser's answer proves a passkey of
	// this person.
	FinishLogin(r *http.Request, subject string, answer []byte) error
}

type ProviderRuntime struct {
	store sessions.Store
	// browserSessions keeps who signed in; the cookie carries only an id.
	browserSessions authsession.Sessions
	// otherProviders is whether a user can sign in some other way, too.
	otherProviders bool
	// recordLogin is told who signed in, once a provider has established it.
	recordLogin func(*authsession.Identity)
	// checkLogin may refuse a sign-in the provider accepted, before it
	// becomes a session.
	checkLogin func(*authsession.Identity) error
	// passwords is where a user's own password is looked up, nil when
	// nothing stores one.
	passwords Passwords
	// twoFactor is the second factor, nil when nothing keeps one.
	twoFactor TwoFactor
	// passkeys are the other second factor, nil for the same reason.
	passkeys Passkeys
}

func NewProviderRuntime(store sessions.Store, browserSessions authsession.Sessions) *ProviderRuntime {
	return &ProviderRuntime{store: store, browserSessions: browserSessions}
}

// UsePasswords registers where a password somebody set for themselves is
// looked up.
func (p *ProviderRuntime) UsePasswords(passwords Passwords) {
	p.passwords = passwords
}

// Password returns the stored password of a user and the configured entry it
// was set against. Without a store, nobody has one.
func (p *ProviderRuntime) Password(subject string) (hash string, from string, err error) {
	if p.passwords == nil {
		return "", "", nil
	}
	return p.passwords.UserPassword(subject)
}

// UseTwoFactor registers where the second factor is kept.
func (p *ProviderRuntime) UseTwoFactor(twoFactor TwoFactor) {
	p.twoFactor = twoFactor
}

// TwoFactorRequired says whether this person has to give a code as well.
func (p *ProviderRuntime) TwoFactorRequired(subject string) bool {
	return p.twoFactor != nil && p.twoFactor.Enabled(subject)
}

// TwoFactorCodes says whether this person has an authenticator app set up.
func (p *ProviderRuntime) TwoFactorCodes(subject string) bool {
	return p.twoFactor != nil && p.twoFactor.CodesEnabled(subject)
}

// CheckTwoFactor says whether the code is theirs.
func (p *ProviderRuntime) CheckTwoFactor(subject string, code string) bool {
	return p.twoFactor != nil && p.twoFactor.Check(subject, code)
}

// UsePasskeys registers where the passkeys are kept.
func (p *ProviderRuntime) UsePasskeys(passkeys Passkeys) {
	p.passkeys = passkeys
}

// HasPasskey says whether this person can sign in with one.
func (p *ProviderRuntime) HasPasskey(subject string) bool {
	return p.passkeys != nil && p.passkeys.Has(subject)
}

// BeginPasskeyLogin returns what the browser needs to answer with a passkey.
func (p *ProviderRuntime) BeginPasskeyLogin(r *http.Request, subject string) (json.RawMessage, error) {
	if p.passkeys == nil {
		return nil, errors.New("this server keeps no passkeys")
	}
	return p.passkeys.BeginLogin(r, subject)
}

// FinishPasskeyLogin says whether the answer proves a passkey of this person.
func (p *ProviderRuntime) FinishPasskeyLogin(r *http.Request, subject string, answer []byte) error {
	if p.passkeys == nil {
		return errors.New("this server keeps no passkeys")
	}
	return p.passkeys.FinishLogin(r, subject, answer)
}

// OnLogin registers what to do when somebody signed in. Every provider ends
// up here, so it is the one place that sees all of them.
func (p *ProviderRuntime) OnLogin(record func(*authsession.Identity)) {
	p.recordLogin = record
}

// OnLoginCheck registers what decides whether a sign-in a provider accepted
// may become a session. Like OnLogin it is the one place that sees every
// provider. An error that is a *RefusedError is the sign-in being refused;
// anything else is the check failing, and refuses it as well.
func (p *ProviderRuntime) OnLoginCheck(check func(*authsession.Identity) error) {
	p.checkLogin = check
}

// RefusedError is a sign-in the provider accepted and the server does not.
// Reason is for the person signing in, Detail for the log: what the person is
// told must not hand out more than they already know.
type RefusedError struct {
	Reason string
	Detail string
}

func (e *RefusedError) Error() string {
	if e.Detail != "" {
		return e.Detail
	}
	return e.Reason
}

// SetProviderCount tells the providers how many there are, so a provider's
// own login page knows whether to offer a way back to the others.
func (p *ProviderRuntime) SetProviderCount(count int) {
	p.otherProviders = count > 1
}

// HasOtherProviders reports whether a user can sign in some other way, too.
func (p *ProviderRuntime) HasOtherProviders() bool {
	return p.otherProviders
}

// maxStoredLength is how long a display name or an email address may be: the
// size of the columns they are kept in.
const maxStoredLength = 255

// storable cuts what an identity provider says about somebody down to what
// every storage backend keeps. A name of 300 characters does not fit the
// column on MySQL, and PostgreSQL takes no NUL in a text; the write of the
// user then failed while the sign-in went on, so the access policies of the
// sign-in before stayed in force.
func storable(value string) string {
	value = strings.ReplaceAll(value, "\x00", "")
	if utf8.RuneCountInString(value) > maxStoredLength {
		value = string([]rune(value)[:maxStoredLength])
	}
	return value
}

func (p *ProviderRuntime) SetSession(w http.ResponseWriter, r *http.Request, s *authsession.AuthSession) error {
	// here, because every provider passes through and what is stored - the
	// session, the user, the devices - takes the name and the email from it
	if s.Identity != nil {
		s.Identity.Name = storable(s.Identity.Name)
		s.Identity.Email = storable(s.Identity.Email)
	}

	if s.Identity != nil && p.checkLogin != nil {
		if err := p.checkLogin(s.Identity); err != nil {
			return err
		}
	}

	if err := authsession.SetSession(p.store, p.browserSessions, r, w, s); err != nil {
		return err
	}

	// Asked once more now that the session exists. Revoking somebody's access
	// marks them first and ends their sessions after, so a sign-in that passed
	// the check above just before the mark can store its session just after
	// the sessions were ended - and it would work again the day the block is
	// lifted. Whoever is refused here was marked before this session existed,
	// so nothing else ends it.
	if s.Identity != nil && p.checkLogin != nil {
		if err := p.checkLogin(s.Identity); err != nil {
			if endErr := p.browserSessions.End(s.ID); endErr != nil {
				traces.Logger(r.Context()).Error(fmt.Errorf("failed to end the session of a sign-in that was refused: %w", endErr))
			}
			// the cookie is on its way already; this takes it back
			_ = authsession.ClearSession(p.store, p.browserSessions, r, w)
			return err
		}
	}

	// A session without an identity is a provider keeping state in the middle
	// of its flow - the OIDC nonce, for instance. Nobody signed in yet.
	if s.Identity != nil && p.recordLogin != nil {
		p.recordLogin(s.Identity)
	}
	return nil
}

func (p *ProviderRuntime) GetSession(r *http.Request) (*authsession.AuthSession, error) {
	return authsession.GetSession(p.store, p.browserSessions, r)
}

// TakeBack ends a session that SetSession has just started for this request
// and withdraws its cookie, for a sign-in that turns out not to stand.
func (p *ProviderRuntime) TakeBack(w http.ResponseWriter, r *http.Request, s *authsession.AuthSession) {
	if s.ID != "" && p.browserSessions != nil {
		if err := p.browserSessions.End(s.ID); err != nil {
			logrus.Error(fmt.Errorf("failed to end a session that must not stand: %w", err))
		}
	}
	w.Header().Del("Set-Cookie")
	_ = p.ClearSession(w, r)
}

func (p *ProviderRuntime) ClearSession(w http.ResponseWriter, r *http.Request) error {
	return authsession.ClearSession(p.store, p.browserSessions, r, w)
}

// Restart sends the browser back to the sign-in page. 303, so that it gets
// there with a GET whatever method brought it here.
func (p *ProviderRuntime) Restart(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/signin?signout=1", http.StatusSeeOther)
}

// Done sends a signed in browser on to the web UI. 303, not 307: after the
// POST of a sign-in form, 307 would make the browser POST the form to "/"
// once more.
func (p *ProviderRuntime) Done(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (p *ProviderRuntime) ShowBanner(w http.ResponseWriter, r *http.Request, banner authsession.Banner) {
	data, err := json.Marshal(banner)
	if err != nil {
		traces.Logger(r.Context()).Error(fmt.Errorf("failed to serialize banner message: %w", err))
		return
	}
	authsession.AddFlash(p.store, r, w, "banner", string(data))
	http.Redirect(w, r, "/signin", http.StatusTemporaryRedirect)
}

func (p *ProviderRuntime) GetBanner(w http.ResponseWriter, r *http.Request) (*authsession.Banner, bool) {
	if v, found := authsession.GetFlash(p.store, r, w, "banner"); found {
		banner := &authsession.Banner{}
		if err := json.Unmarshal([]byte(v), banner); err == nil {
			return banner, true
		}
	}
	return nil, false
}
