package authconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"

	"github.com/sirupsen/logrus"

	"github.com/freifunkMUC/wg-access-server/internal/authnz/authsession"
)

// passwordChangedText is for somebody whose password was right when it was
// checked and was no longer the account's when the session started.
const passwordChangedText = "The password of this account was changed just now. Sign in again."

// passwordMark changes whenever the password a user set for themselves does.
// It is a hash of the stored hash, which is salted: it may travel in the
// cookie of a pending login and tells nothing about the password. It is empty
// when the storage cannot say, and an empty mark never compares as unchanged.
func passwordMark(runtime *ProviderRuntime, subject string) string {
	hash, from, err := passwordOf(runtime, subject)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256([]byte(hash + "\x00" + from))
	return hex.EncodeToString(sum[:])
}

// markUnreadText is for somebody whose password was right at a moment when
// the storage could not say which password that is.
const markUnreadText = "The sign-in could not be completed just now. Try again in a moment."

// refuseUnmarked says whether a sign-in has to end after a right password
// because its mark could not be read. Going on would leave nothing to compare
// later, and in the cookie of a pending login an empty mark is what a login
// begun on v1.6.0 looks like, which is let through.
func refuseUnmarked(r *http.Request, username, mark string) bool {
	if mark != "" {
		return false
	}
	logrus.Warnf("Refused login for user '%s': the storage could not be read while they signed in (remote address: %s)",
		username, r.RemoteAddr)
	return true
}

// startedBefore says whether the password step of a pending login was taken
// by v1.6.0, which kept no mark. Such a login is completed as that version
// would have, so that an upgrade does not end the sign-ins under way. This can
// go with the release after next: a pending login lasts minutes.
func startedBefore(pending *authsession.PendingLogin) bool {
	return pending.PasswordMark == ""
}

// pendingPasswordChanged says, before the second step is looked at, whether
// the password of a pending login is no longer the one that was checked. The
// answer to the second step is not used up then: a code or a recovery code
// works once. It is asked again once the session exists, see
// passwordChangedSince; this look alone would leave a gap.
func pendingPasswordChanged(r *http.Request, runtime *ProviderRuntime, pending *authsession.PendingLogin) bool {
	if startedBefore(pending) {
		return false
	}
	if now := passwordMark(runtime, pending.Subject); now != "" && now == pending.PasswordMark {
		return false
	}
	logrus.Warnf("Refused login for user '%s': the password was changed, or could not be read, before the second step (remote address: %s)",
		pending.Subject, r.RemoteAddr)
	return true
}

// passwordChangedSince takes the session back if the password is not the one
// from before the check any more. A password change ends the sessions there
// are at that moment; a sign-in with the old password that was being checked
// just then started its session afterwards and kept it. Looking only after
// the session exists leaves no gap: either the change still finds the session
// and ends it, or the change is already visible here.
func passwordChangedSince(w http.ResponseWriter, r *http.Request, runtime *ProviderRuntime, session *authsession.AuthSession, mark string) bool {
	if now := passwordMark(runtime, session.Identity.Subject); now != "" && now == mark {
		return false
	}
	logrus.Warnf("Refused login for user '%s': the password was changed while they signed in (remote address: %s)",
		session.Identity.Subject, r.RemoteAddr)
	runtime.TakeBack(w, r, session)
	return true
}
