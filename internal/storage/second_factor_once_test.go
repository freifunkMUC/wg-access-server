package storage

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A code, a recovery code and the answer to a passkey challenge each count
// once. With several replicas no lock in a process can see to that: the
// storage has to compare and write in one statement, and tell exactly one of
// the callers that it was theirs.
func TestSecondFactorStateIsUsedOnce(t *testing.T) {
	backends := map[string]string{
		"memory":   "memory://",
		"sqlite3":  "sqlite3://" + filepath.Join(t.TempDir(), "once.db"),
		"postgres": os.Getenv("WG_TEST_POSTGRES_URI"),
		"mysql":    os.Getenv("WG_TEST_MYSQL_URI"),
	}

	for name, uri := range backends {
		if uri == "" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			// two replicas on one database; the memory storage has only one
			var replicas []Storage
			for len(replicas) < 2 {
				s, err := NewStorage(uri)
				if err != nil {
					t.Fatal(err)
				}
				if err := s.Open(); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = s.Close() })
				replicas = append(replicas, s)
				if name == "memory" {
					replicas = append(replicas, s)
				}
			}
			first := replicas[0]

			subject := "used-once-" + name
			_ = first.DeleteUser(subject)
			t.Cleanup(func() { _ = first.DeleteUser(subject) })
			if err := first.SaveUser(&User{Subject: subject, Provider: "simple", LastLogin: time.Now()}); err != nil {
				t.Fatal(err)
			}

			// not confirmed yet: nothing to use
			if err := first.SetUserTOTP(subject, TOTPState{Secret: "JBSWY3DPEHPK3PXP", Recovery: "aa,bb,cc"}); err != nil {
				t.Fatal(err)
			}
			if used, err := first.UseTOTPStep(subject, 11); err != nil || used {
				t.Errorf("a step of an unconfirmed second factor: used=%v, %v", used, err)
			}
			if used, err := first.UseRecoveryCode(subject, "aa,bb,cc", "aa,cc"); err != nil || used {
				t.Errorf("a recovery code of an unconfirmed second factor: used=%v, %v", used, err)
			}

			enabled := time.Now().UTC().Truncate(time.Second)
			if err := first.SetUserTOTP(subject, TOTPState{Secret: "JBSWY3DPEHPK3PXP", EnabledAt: &enabled, Recovery: "aa,bb,cc", LastStep: 10}); err != nil {
				t.Fatal(err)
			}
			const challenge = `{"challenge":"AAAA"}`
			until := time.Now().Add(time.Minute).UTC().Truncate(time.Second)
			if err := first.SetWebauthnChallenge(subject, challenge, &until); err != nil {
				t.Fatal(err)
			}

			atOnce := func(what string, use func(s Storage) (bool, error)) {
				t.Helper()
				var used atomic.Int32
				var wg sync.WaitGroup
				start := make(chan struct{})
				for i := 0; i < 16; i++ {
					wg.Add(1)
					go func(s Storage) {
						defer wg.Done()
						<-start
						ok, err := use(s)
						if err != nil {
							t.Errorf("%s: %v", what, err)
						}
						if ok {
							used.Add(1)
						}
					}(replicas[i%2])
				}
				close(start)
				wg.Wait()
				if got := used.Load(); got != 1 {
					t.Errorf("%s was used %d times by 16 callers at once, want once", what, got)
				}
			}

			atOnce("a time step", func(s Storage) (bool, error) { return s.UseTOTPStep(subject, 11) })
			atOnce("a recovery code", func(s Storage) (bool, error) { return s.UseRecoveryCode(subject, "aa,bb,cc", "aa,cc") })
			atOnce("a passkey challenge", func(s Storage) (bool, error) { return s.TakeWebauthnChallenge(subject, challenge) })

			// the step before, the same one again, and somebody unknown
			for _, step := range []int64{10, 11} {
				if used, err := first.UseTOTPStep(subject, step); err != nil || used {
					t.Errorf("step %d after step 11: used=%v, %v", step, used, err)
				}
			}
			if used, err := first.UseTOTPStep(subject+"-nobody", 12); err != nil || used {
				t.Errorf("a step of nobody: used=%v, %v", used, err)
			}
			if used, err := first.TakeWebauthnChallenge(subject, ""); err != nil || used {
				t.Errorf("no challenge was taken: used=%v, %v", used, err)
			}

			user, err := replicas[1].GetUser(subject)
			if err != nil {
				t.Fatal(err)
			}
			if user.TotpLastStep != 11 || user.TotpRecovery != "aa,cc" || user.WebauthnChallenge != "" || user.WebauthnChallengeUntil != nil {
				t.Errorf("stored: step %d, recovery %q, challenge %q until %v", user.TotpLastStep, user.TotpRecovery, user.WebauthnChallenge, user.WebauthnChallengeUntil)
			}
			if user.TotpSecret != "JBSWY3DPEHPK3PXP" || user.TotpEnabledAt == nil {
				t.Error("using a code touched the rest of the second factor")
			}
		})
	}
}
