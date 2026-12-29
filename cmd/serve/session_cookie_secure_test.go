package serve

import (
	"testing"

	"github.com/freifunkMUC/wg-access-server/internal/authnz/authconfig"
)

// The Secure flag of the session cookie could only be set in a config file.
// An installation configured through the environment alone, as the Compose
// examples are, had no way to turn it on.
func TestTheSessionCookieCanBeMarkedSecureWithoutAConfigFile(t *testing.T) {
	cmd := adminConfig(t, nil)
	cmd.SessionCookieSecure = true
	conf, fataled, _ := runReadConfig(t, cmd)
	if fataled {
		t.Fatal("the configuration was refused")
	}
	if conf.Auth.SessionStore == nil || !conf.Auth.SessionStore.Secure {
		t.Error("the session cookie is not marked Secure")
	}

	// what the file configured about the session store stays
	cmd = adminConfig(t, nil)
	cmd.SessionCookieSecure = true
	cmd.AppConfig.Auth.SessionStore = &authconfig.SessionStoreConfig{MaxAge: "24h"}
	conf, _, _ = runReadConfig(t, cmd)
	if conf.Auth.SessionStore.MaxAge != "24h" || !conf.Auth.SessionStore.Secure {
		t.Errorf("session store is %+v, want the configured maxAge and Secure", *conf.Auth.SessionStore)
	}

	// and the default is what it was
	conf, _, _ = runReadConfig(t, adminConfig(t, nil))
	if conf.Auth.SessionStore != nil && conf.Auth.SessionStore.Secure {
		t.Error("the session cookie is marked Secure without anybody asking for it")
	}
}
