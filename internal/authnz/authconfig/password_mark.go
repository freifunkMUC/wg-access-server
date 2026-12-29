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
