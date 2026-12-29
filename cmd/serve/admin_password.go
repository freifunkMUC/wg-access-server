package serve

import (
	"github.com/sirupsen/logrus"

	"github.com/freifunkMUC/wg-access-server/internal/authnz/authconfig"
	"github.com/freifunkMUC/wg-access-server/internal/config"
	"github.com/freifunkMUC/wg-access-server/internal/storage"
)

// noteOwnAdminPassword says at start that the admin has set a password of
// their own, which is why the configured one does not sign in - otherwise
// that looks like a broken configuration. It names no password and no hash.
func noteOwnAdminPassword(conf *config.AppConfig, users storage.UserStorage) {
	if conf.AdminPassword == "" || conf.AdminUsername == "" {
		return
	}
	entry, listed := conf.Auth.ConfiguredEntry(conf.AdminUsername)
	if !listed {
		return
	}
	user, err := users.GetUser(conf.AdminUsername)
	if err != nil || user == nil || user.PasswordHash == "" {
		return
	}
	if authconfig.SameEntry(user.PasswordFrom, entry) {
		logrus.Infof("The admin user '%s' has set a password of their own under Account settings: that one signs in, the configured admin password does not. To take it back, change the configured admin password.", conf.AdminUsername)
	}
}
