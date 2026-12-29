package serve

import (
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/freifunkMUC/wg-embed/pkg/wgembed"
	"golang.org/x/crypto/bcrypt"

	"github.com/freifunkMUC/wg-access-server/internal/authnz/authconfig"
	"github.com/freifunkMUC/wg-access-server/internal/branding"
	"github.com/freifunkMUC/wg-access-server/internal/config"
	"github.com/freifunkMUC/wg-access-server/internal/devices"
	"github.com/freifunkMUC/wg-access-server/internal/storage"
	"github.com/freifunkMUC/wg-access-server/internal/users"
	"github.com/freifunkMUC/wg-access-server/internal/websessions"
)

// failingReads is a storage whose n-th read of a user, or next read of the
// passkeys, fails once - a database that is failing over, or out of
// connections for a moment.
type failingReads struct {
	storage.Storage
	failUserAt atomic.Int32
	userReads  atomic.Int32
	failKeys   atomic.Bool
}

func (f *failingReads) GetUser(subject string) (*storage.User, error) {
	if f.userReads.Add(1) == f.failUserAt.Load() {
		return nil, errors.New("too many connections")
	}
	return f.Storage.GetUser(subject)
}

func (f *failingReads) ListPasskeys(owner string) ([]*storage.Passkey, error) {
	if f.failKeys.Swap(false) {
		return nil, errors.New("too many connections")
	}
	return f.Storage.ListPasskeys(owner)
}

// Somebody with a second factor must not be signed in by their password
// alone because the storage could not be asked about it at that moment.
func TestTheSecondFactorIsAskedForWhenTheStorageFails(t *testing.T) {
	const password = "correct-horse-battery"
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	look, err := branding.Load(config.BrandingConfig{})
	if err != nil {
		t.Fatal(err)
	}

	store := &failingReads{Storage: storage.NewMemoryStorage()}
	wg := wgembed.NewNoOpInterface()
	conf := &config.AppConfig{HttpEnabled: true, ExternalHost: "127.0.0.1"}
	conf.Auth.Simple = &authconfig.SimpleAuthConfig{Users: []string{"alice:" + string(hash)}}
	router, err := newRouter(conf, devices.New(wg, store, "10.44.0.0/24", ""), store, wg, websessions.New(store, time.Hour), look)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)

	// signedIn posts the right password and says whether that was enough
	signedIn := func() bool {
		t.Helper()
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		res, err := client.PostForm(server.URL+"/signin/simpleauth", url.Values{"username": {"alice"}, "password": {password}})
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		_, _ = io.Copy(io.Discard, res.Body)
		return res.StatusCode == http.StatusSeeOther && res.Header.Get("Location") == "/"
	}

	if !signedIn() {
		t.Fatal("alice could not sign in before she had a second factor")
	}

	secret, err := users.NewTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	enabled := time.Now().UTC()
	if err := store.SetUserTOTP("alice", storage.TOTPState{Secret: secret, EnabledAt: &enabled}); err != nil {
		t.Fatal(err)
	}
	if signedIn() {
		t.Fatal("the password alone signed in somebody with a second factor")
	}

	// whichever read of the user fails during the sign-in
	for n := int32(1); n <= 4; n++ {
		store.userReads.Store(0)
		store.failUserAt.Store(n)
		if signedIn() {
			t.Errorf("the password alone signed alice in when read %d of her user failed", n)
		}
	}
	store.failUserAt.Store(0)

	// the same for somebody whose second factor is a passkey
	if err := store.SetUserTOTP("alice", storage.TOTPState{}); err != nil {
		t.Fatal(err)
	}
	if err := store.AddPasskey(&storage.Passkey{ID: "key", Owner: "alice", Name: "key", Data: []byte("{}"), CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if signedIn() {
		t.Fatal("the password alone signed in somebody with a passkey")
	}
	store.failKeys.Store(true)
	if signedIn() {
		t.Error("the password alone signed alice in when her passkeys could not be read")
	}
}
