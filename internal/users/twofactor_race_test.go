package users

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/freifunkMUC/wg-access-server/internal/storage"
)

// A code sent twice at once must sign in only once, whether it is from the
// app or a recovery code.
func TestACodeCountsOnceWhenSentTwiceAtOnce(t *testing.T) {
	tf, _ := twoFactor(t)
	recovery := enrol(t, tf, "alice")

	user, err := tf.storage.GetUser("alice")
	if err != nil {
		t.Fatal(err)
	}
	// a step after the one the enrolment used
	code, err := TOTPCode(user.TotpSecret, time.Now().Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	tf.now = func() time.Time { return time.Now().Add(30 * time.Second) }

	for name, given := range map[string]string{"app": code, "recovery": recovery[0]} {
		var accepted atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if tf.Check("alice", given) {
					accepted.Add(1)
				}
			}()
		}
		wg.Wait()
		if got := accepted.Load(); got != 1 {
			t.Errorf("%s code signed in %d times, want once", name, got)
		}
	}
}

// readTogether makes two replicas read a user before either of them writes,
// which is what happens when one code reaches both at the same moment.
type readTogether struct {
	storage.Storage
	both *sync.WaitGroup
}

func (r readTogether) GetUser(subject string) (*storage.User, error) {
	user, err := r.Storage.GetUser(subject)
	r.both.Done()
	r.both.Wait()
	return user, err
}

// Several replicas share the database and nothing else. The lock in TwoFactor
// does not reach the other one, so the storage has to settle which of two
// sign-ins with the same code was first.
func TestACodeCountsOnceAcrossReplicas(t *testing.T) {
	backends := map[string]string{
		"sqlite3":  "sqlite3://" + filepath.Join(t.TempDir(), "replicas.db"),
		"postgres": os.Getenv("WG_TEST_POSTGRES_URI"),
		"mysql":    os.Getenv("WG_TEST_MYSQL_URI"),
	}

	for name, uri := range backends {
		if uri == "" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			var replicas []storage.Storage
			for range 2 {
				s, err := storage.NewStorage(uri)
				if err != nil {
					t.Fatal(err)
				}
				if err := s.Open(); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = s.Close() })
				replicas = append(replicas, s)
			}

			subject := "replicas-" + name
			_ = replicas[0].DeleteUser(subject)
			t.Cleanup(func() { _ = replicas[0].DeleteUser(subject) })
			if err := replicas[0].SaveUser(&storage.User{Subject: subject, Provider: "simple", LastLogin: time.Now()}); err != nil {
				t.Fatal(err)
			}
			recovery := enrol(t, NewTwoFactor(replicas[0], nil, "wg-access-server"), subject)
			user, err := replicas[0].GetUser(subject)
			if err != nil {
				t.Fatal(err)
			}
			// a step after the one the enrolment used
			later := func() time.Time { return time.Now().Add(30 * time.Second) }
			code, err := TOTPCode(user.TotpSecret, later())
			if err != nil {
				t.Fatal(err)
			}

			for what, given := range map[string]string{"app": code, "recovery": recovery[0]} {
				both := &sync.WaitGroup{}
				both.Add(2)
				var accepted atomic.Int32
				var wg sync.WaitGroup
				for _, s := range replicas {
					tf := NewTwoFactor(readTogether{s, both}, nil, "wg-access-server")
					tf.now = later
					wg.Add(1)
					go func() {
						defer wg.Done()
						if tf.Check(subject, given) {
							accepted.Add(1)
						}
					}()
				}
				wg.Wait()
				if got := accepted.Load(); got != 1 {
					t.Errorf("%s code signed in on %d replicas, want one", what, got)
				}
			}
		})
	}
}
