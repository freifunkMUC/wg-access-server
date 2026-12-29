package devices

import (
	"database/sql"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// ownDatabase creates a database for one test on the server uri names and
// returns the URI of it. The database that uri names is shared with the other
// test packages, which run at the same time and count what is in it; a test
// that adds and removes devices for a while keeps out of their way here.
func ownDatabase(t *testing.T, backend string, uri string) string {
	t.Helper()
	u, err := url.Parse(uri)
	require.NoError(t, err)

	driver, dsn := "pgx", uri
	if backend == "mysql" {
		password, _ := u.User.Password()
		driver, dsn = "mysql", fmt.Sprintf("%s:%s@tcp(%s)/", u.User.Username(), password, u.Host)
	}
	admin, err := sql.Open(driver, dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = admin.Close() })

	name := fmt.Sprintf("wgas_devices_%d", time.Now().UnixNano())
	_, err = admin.Exec("CREATE DATABASE " + name)
	require.NoError(t, err)
	t.Cleanup(func() {
		drop := "DROP DATABASE " + name
		if driver == "pgx" {
			drop += " WITH (FORCE)"
		}
		if _, err := admin.Exec(drop); err != nil {
			t.Logf("failed to drop the test database %s: %v", name, err)
		}
	})

	own := *u
	own.Path = "/" + name
	return own.String()
}
