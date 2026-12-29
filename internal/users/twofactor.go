package users

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/freifunkMUC/wg-access-server/internal/storage"
)

var (
	// ErrNoTwoFactor is asking about a second factor of somebody who has
	// none, or finishing an enrolment nobody started.
	ErrNoTwoFactor = errors.New("this account has no second factor")
	// ErrTwoFactorSet is starting an enrolment for somebody who already has
	// one. Turning it off first is deliberate: it is the step that asks for
	// the password.
	ErrTwoFactorSet = errors.New("this account already has a second factor")
	// ErrWrongCode is a code that is not the code.
	ErrWrongCode = errors.New("wrong code")
)

// recoveryCodes is how many are handed out at once, and how long each is.
// Ten is what fits on a sticky note; twenty base32 characters is 100 bits,
// which nobody guesses.
const (
	recoveryCodes      = 10
	recoveryCodeBytes  = 13
	recoveryCodeGroups = 4
)

// TwoFactor is the second factor of the built-in sign-in: a code from an
// authenticator app, and the recovery codes for when the phone is gone.
//
// The secret is kept as the app needs it - a shared secret cannot be hashed,
// or neither side could compute the same code. It is worth no less protection
// than the device keys in the same database. The recovery codes are hashed:
// they are long random strings, so a fast hash is enough, and a slow one
// would make checking ten of them per attempt a way to hold the server up.
type TwoFactor struct {
	// mu makes reading and writing somebody's second factor one step. Without
	// it, a code sent twice at once was accepted twice, and a sign-in could
	// write back a second factor that was turned off in the meantime.
	mu        sync.Mutex
	storage   storage.UserStorage
	passwords *Passwords
	// passkeys are the other kind of second factor. Somebody with a passkey
	// is asked for one even without a code from an app.
	passkeys *Passkeys
	issuer   string
	now      func() time.Time
}

// UsePasskeys says where the passkeys are, so that having one counts as a
// second factor.
func (t *TwoFactor) UsePasskeys(passkeys *Passkeys) {
	t.passkeys = passkeys
}

func NewTwoFactor(s storage.UserStorage, passwords *Passwords, issuer string) *TwoFactor {
	return &TwoFactor{storage: s, passwords: passwords, issuer: issuer, now: time.Now}
}

// Enabled says whether this person is asked for a second factor when they
// sign in - a code from their app, or a passkey.
//
// When the storage cannot say, the answer is yes. A password would otherwise
// be the whole sign-in for as long as the database does not answer, for
// somebody who set a second factor up so that it never is. Nobody signs in
// with a second factor that cannot be read either, so this only costs the
// people without one a sign-in during the failure.
func (t *TwoFactor) Enabled(subject string) bool {
	if t.passkeys != nil {
		passkeys, err := t.passkeys.List(subject)
		if err != nil {
			logrus.Warn(fmt.Errorf("failed to read the passkeys of %q, asking for a second factor: %w", subject, err))
			return true
		}
		if len(passkeys) > 0 {
			return true
		}
	}
	return t.CodesEnabled(subject)
}

// CodesEnabled is the narrower question: whether they have an authenticator
// app set up. The UI asks it to know what to offer, and the sign-in asks it
// to know whether a code field is worth showing. It answers yes when the
// storage cannot say, for the reason Enabled does.
func (t *TwoFactor) CodesEnabled(subject string) bool {
	user, err := t.storage.GetUser(subject)
	switch {
	case errors.Is(err, storage.ErrUserNotFound):
		return false
	case err != nil:
		logrus.Warn(fmt.Errorf("failed to read the second factor of %q, asking for a code: %w", subject, err))
		return true
	case user == nil:
		return false
	}
	return user.TwoFactorEnabled()
}

// Guards says whether this person has something here that stands between
// their configured password and their account: a second factor, or a password
// they set for themselves. Forgetting the user forgets those as well.
func (t *TwoFactor) Guards(subject string) (bool, error) {
	user, err := t.storage.GetUser(subject)
	switch {
	case errors.Is(err, storage.ErrUserNotFound):
		// no row, but the passkeys are kept apart from it
	case err != nil:
		return false, fmt.Errorf("failed to read the user: %w", err)
	case user.TwoFactorEnabled() || user.PasswordHash != "":
		return true, nil
	}
	if t.passkeys == nil {
		return false, nil
	}
	passkeys, err := t.passkeys.List(subject)
	if err != nil {
		return false, fmt.Errorf("failed to read the passkeys: %w", err)
	}
	return len(passkeys) > 0, nil
}

// Start begins an enrolment: a fresh secret, and the URI the QR code holds.
// Nothing is asked of the user yet - the secret only counts once they have
// proved with a code that their app has it too.
func (t *TwoFactor) Start(subject string, account string) (secret string, uri string, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	user, err := t.storage.GetUser(subject)
	if err != nil || user == nil {
		return "", "", ErrNoPasswordHere
	}
	if user.TwoFactorEnabled() {
		return "", "", ErrTwoFactorSet
	}

	secret, err = NewTOTPSecret()
	if err != nil {
		return "", "", err
	}

	// Stored unconfirmed, and it replaces any earlier unconfirmed one: an
	// enrolment somebody abandoned must not be finishable later.
	if err := t.storage.SetUserTOTP(subject, storage.TOTPState{Secret: secret}); err != nil {
		return "", "", fmt.Errorf("failed to store the new second factor: %w", err)
	}

	return secret, TOTPURI(t.issuer, account, secret), nil
}

// Confirm finishes an enrolment with a code from the app, and returns the
// recovery codes. They are shown once: what is kept here cannot produce them
// again.
func (t *TwoFactor) Confirm(subject string, code string) ([]string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	user, err := t.storage.GetUser(subject)
	if err != nil || user == nil {
		return nil, ErrNoPasswordHere
	}
	if user.TwoFactorEnabled() {
		return nil, ErrTwoFactorSet
	}
	if user.TotpSecret == "" {
		return nil, ErrNoTwoFactor
	}
	// The step is remembered as for a sign-in: the code that turns the
	// second factor on was typed where somebody may have seen it, and must
	// not sign anybody in afterwards.
	step, ok := CheckTOTPStep(user.TotpSecret, code, t.now())
	if !ok {
		return nil, ErrWrongCode
	}

	codes, hashes, err := newRecoveryCodes()
	if err != nil {
		return nil, err
	}

	enabled := t.now().UTC()
	if err := t.storage.SetUserTOTP(subject, storage.TOTPState{
		Secret:    user.TotpSecret,
		EnabledAt: &enabled,
		Recovery:  strings.Join(hashes, ","),
		LastStep:  step,
	}); err != nil {
		return nil, fmt.Errorf("failed to store the second factor: %w", err)
	}

	return codes, nil
}

// Check is the sign-in asking whether a code is right: one from the app, or
// one of the recovery codes, which is used up by being right.
func (t *TwoFactor) Check(subject string, given string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	user, err := t.storage.GetUser(subject)
	if err != nil || user == nil || !user.TwoFactorEnabled() {
		return false
	}

	if step, ok := CheckTOTPStep(user.TotpSecret, given, t.now()); ok {
		// A code is good for three steps, so the one that just signed
		// somebody in must not sign anybody in again. Anything up to the
		// last accepted step is refused, which also covers the step before
		// it that the clock skew window would otherwise still take.
		//
		// The storage compares and writes in one statement: with several
		// replicas the lock above is not shared, and the database is the
		// only place that can say which of two sign-ins was first. A
		// failure refuses, which is the safe way to be wrong here.
		used, err := t.storage.UseTOTPStep(subject, step)
		return err == nil && used
	}

	left, found := useRecoveryCode(user.TotpRecovery, given)
	if !found {
		return false
	}
	// Only while the codes are still the ones read above: the same one sent
	// to another replica, or a reset in between, makes this one too late.
	used, err := t.storage.UseRecoveryCode(subject, user.TotpRecovery, left)
	return err == nil && used
}

// ReplaceRecoveryCodes hands out a fresh set and forgets the old one. It is
// for somebody who has used most of theirs, or who cannot find the paper any
// more - both of which used to mean turning the second factor off and on
// again, with the enrolment and the authenticator app to redo.
//
// The password is asked for the same reason Disable asks: a browser somebody
// left signed in must not be able to print new codes. The authenticator app
// is left alone - the secret does not change, so nothing has to be scanned
// again.
func (t *TwoFactor) ReplaceRecoveryCodes(subject string, password string) ([]string, error) {
	if t.passwords == nil {
		return nil, ErrNoPasswordHere
	}

	user, err := t.storage.GetUser(subject)
	if err != nil || user == nil {
		return nil, ErrNoPasswordHere
	}
	// Recovery codes belong to the authenticator app. Somebody whose only
	// second factor is a passkey has none to replace.
	if !user.TwoFactorEnabled() {
		return nil, ErrNoTwoFactor
	}

	if err := t.passwords.Verify(subject, password); err != nil {
		return nil, err
	}

	// Read again under the lock: the password check is slow and must not
	// hold up everybody else's sign-in, and what was read before it may have
	// changed since.
	t.mu.Lock()
	defer t.mu.Unlock()
	user, err = t.storage.GetUser(subject)
	if err != nil || user == nil {
		return nil, ErrNoPasswordHere
	}
	if !user.TwoFactorEnabled() {
		return nil, ErrNoTwoFactor
	}

	codes, hashes, err := newRecoveryCodes()
	if err != nil {
		return nil, err
	}

	// Everything else about the enrolment is carried over: the secret, when
	// it was confirmed, and the last step a code was accepted at - dropping
	// that last one would make a code that just signed somebody in usable
	// again.
	state := user.TOTP()
	state.Recovery = strings.Join(hashes, ",")
	if err := t.storage.SetUserTOTP(subject, state); err != nil {
		return nil, fmt.Errorf("failed to store the new recovery codes: %w", err)
	}

	return codes, nil
}

// Disable turns the second factor off. It asks for the password: somebody who
// walked up to an unlocked browser must not be able to take it away.
func (t *TwoFactor) Disable(subject string, password string) error {
	if t.passwords == nil {
		return ErrNoPasswordHere
	}
	if err := t.passwords.Verify(subject, password); err != nil {
		return err
	}
	// This turns the authenticator app off, and passkeys are removed one by
	// one. With no app there is nothing to turn off, and saying it worked
	// would leave somebody believing their passkey is no longer asked for.
	if user, err := t.storage.GetUser(subject); err != nil || user == nil || !user.TwoFactorEnabled() {
		return ErrNoTwoFactor
	}
	return t.clear(subject)
}

// Reset takes the second factor away without a password, for an admin helping
// somebody whose phone is gone. Their password alone signs them in again, so
// it is as much trust as handing out a password.
//
// All of it goes: the authenticator app and every passkey. A passkey left
// behind would still be asked for, and the device that is gone - lost, or
// taken - is where it is.
func (t *TwoFactor) Reset(subject string) error {
	user, err := t.storage.GetUser(subject)
	if err != nil || user == nil {
		return ErrNoPasswordHere
	}

	var passkeys []*storage.Passkey
	if t.passkeys != nil {
		if passkeys, err = t.passkeys.List(subject); err != nil {
			return fmt.Errorf("failed to read the passkeys: %w", err)
		}
	}
	if !user.TwoFactorEnabled() && user.TotpSecret == "" && len(passkeys) == 0 {
		return ErrNoTwoFactor
	}

	for _, passkey := range passkeys {
		if err := t.passkeys.Delete(subject, passkey.ID); err != nil && !errors.Is(err, ErrNoPasskey) {
			return err
		}
	}
	return t.clear(subject)
}

func (t *TwoFactor) clear(subject string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.storage.SetUserTOTP(subject, storage.TOTPState{}); err != nil {
		return fmt.Errorf("failed to remove the second factor: %w", err)
	}
	return nil
}

// RecoveryCodesLeft is how many are still unused, which is what the UI shows.
func (t *TwoFactor) RecoveryCodesLeft(subject string) int {
	user, err := t.storage.GetUser(subject)
	if err != nil || user == nil {
		return 0
	}
	return len(splitCodes(user.TotpRecovery))
}

// newRecoveryCodes returns the codes to show once and the hashes to keep.
func newRecoveryCodes() ([]string, []string, error) {
	codes := make([]string, 0, recoveryCodes)
	hashes := make([]string, 0, recoveryCodes)
	for range recoveryCodes {
		buf := make([]byte, recoveryCodeBytes)
		if _, err := rand.Read(buf); err != nil {
			return nil, nil, fmt.Errorf("failed to generate recovery codes: %w", err)
		}
		code := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf)
		codes = append(codes, group(code))
		hashes = append(hashes, hashRecoveryCode(code))
	}
	return codes, hashes, nil
}

// group writes a code as "ABCD-EFGH-..." so it can be read out loud and typed
// without losing the place. The dashes are not part of the code.
func group(code string) string {
	parts := []string{}
	for i := 0; i < len(code); i += recoveryCodeGroups {
		end := min(i+recoveryCodeGroups, len(code))
		parts = append(parts, code[i:end])
	}
	return strings.Join(parts, "-")
}

// hashRecoveryCode is SHA-256 of the code as it was generated: upper case,
// without the dashes that are only there to read it by.
func hashRecoveryCode(code string) string {
	sum := sha256.Sum256([]byte(normalizeRecoveryCode(code)))
	return hex.EncodeToString(sum[:])
}

func normalizeRecoveryCode(code string) string {
	return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(code), "-", ""))
}

// useRecoveryCode returns the codes that are left and whether one was used.
// Every stored code is compared, so how long this takes says nothing about
// which one matched or whether any did.
func useRecoveryCode(stored string, given string) (string, bool) {
	wanted := hashRecoveryCode(given)
	left := []string{}
	used := false
	for _, hash := range splitCodes(stored) {
		if subtle.ConstantTimeCompare([]byte(hash), []byte(wanted)) == 1 {
			used = true
			continue
		}
		left = append(left, hash)
	}
	if !used {
		return stored, false
	}
	return strings.Join(left, ","), true
}

func splitCodes(stored string) []string {
	codes := []string{}
	for _, code := range strings.Split(stored, ",") {
		if code = strings.TrimSpace(code); code != "" {
			codes = append(codes, code)
		}
	}
	return codes
}
