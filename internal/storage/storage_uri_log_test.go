package storage

import (
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
)

// The storage URI holds the database password. Hiding the one in the user
// part left the others: a connection parameter, and a password that needs
// percent-encoding and did not get it.
func TestTheStoragePasswordIsNotLogged(t *testing.T) {
	// "hunter" stands for the password in every one of them
	for uri, shown := range map[string]string{
		"postgresql://wgas:hunter@db.test:5432/wgas":             "postgresql://db.test:5432/wgas",
		"postgresql://wgas@db.test/wgas?password=hunter":         "postgresql://db.test/wgas",
		"mysql://wgas:hunter@db.test:3306/wgas?tls=skip-verify":  "mysql://db.test:3306/wgas",
		"postgresql://wgas:12/hunter@db.test/wgas":               "",
		"postgresql://wgas:hunter?hunter@db.test/wgas":           "",
		"postgresql://wgas:ab#hunter@db.test/wgas":               "",
		"postgresql://wgas:12?x=hunter@db.test/wgas":             "",
		"postgresql://wgas:hunter%zz@db.test/wgas":               "",
		"nosuchbackend://wgas:hunter@db.test/wgas?password=hunt": "",
		"sqlite3:///var/lib/wg-access-server/db.sqlite3":         "sqlite3:///var/lib/wg-access-server/db.sqlite3",
	} {
		hook := test.NewLocal(logrus.StandardLogger())
		_, err := NewStorage(uri)
		var said []string
		if err != nil {
			said = append(said, err.Error())
		}
		for _, entry := range hook.AllEntries() {
			said = append(said, entry.Message)
		}
		hook.Reset()

		all := strings.Join(said, "\n")
		if strings.Contains(all, "hunt") {
			t.Errorf("%s: the password is in what was logged or returned: %s", uri, all)
		}
		if shown != "" && !strings.Contains(all, shown) {
			t.Errorf("%s: the log does not say where the storage is (%q): %s", uri, shown, all)
		}
	}
}
