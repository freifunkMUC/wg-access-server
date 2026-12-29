package migrate

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/freifunkMUC/wg-access-server/internal/storage"
)

// The command is run again after a failure, or to carry over what changed
// since. The second run must not stop at what the first one copied, and what
// keeps somebody out - an admin revoked their access - has to arrive even if
// the user was already there.
//
// MySQL is the destination where a user without a password of their own used
// to stop the first run: WG_TEST_MYSQL_URI.
func TestCopyAllAgain(t *testing.T) {
	destinations := map[string]string{
		"sqlite3": "sqlite3://" + filepath.Join(t.TempDir(), "dest.db"),
		"mysql":   os.Getenv("WG_TEST_MYSQL_URI"),
	}

	for name, uri := range destinations {
		if uri == "" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			src := openForTest(t, "memory://")
			dest := openForTest(t, uri)

			subject := "copy-again-" + name
			token := &storage.APIToken{ID: "copyagain" + name, Owner: subject, Name: "script", Hash: "hash-copy-again-" + name, Identity: "{}", CreatedAt: time.Now().UTC().Truncate(time.Second)}
			clean := func() {
				_ = dest.DeleteToken(token.ID)
				_ = dest.DeleteUser(subject)
			}
			clean()
			t.Cleanup(clean)

			// no password of their own and no second factor
			if err := src.SaveUser(&storage.User{Subject: subject, Provider: "simple", Name: subject, LastLogin: time.Now().UTC().Truncate(time.Second)}); err != nil {
				t.Fatal(err)
			}
			if err := src.SaveToken(token); err != nil {
				t.Fatal(err)
			}

			if err := copyAll(src, dest); err != nil {
				t.Fatalf("first run: %v", err)
			}

			// an admin revokes the access before the second run
			if err := src.SetUserDisabled(subject, true); err != nil {
				t.Fatal(err)
			}
			if err := copyAll(src, dest); err != nil {
				t.Fatalf("second run: %v", err)
			}

			user, err := dest.GetUser(subject)
			if err != nil {
				t.Fatal(err)
			}
			if !user.Disabled {
				t.Error("the user's access is revoked in the source and not in the destination")
			}
			tokens, err := dest.ListTokens(subject)
			if err != nil {
				t.Fatal(err)
			}
			if len(tokens) != 1 {
				t.Errorf("%d tokens in the destination, want the one", len(tokens))
			}
		})
	}
}
