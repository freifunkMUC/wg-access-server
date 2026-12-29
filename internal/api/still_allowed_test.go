package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/freifunkMUC/wg-access-server/internal/apitokens"
	"github.com/freifunkMUC/wg-access-server/internal/authnz"
	"github.com/freifunkMUC/wg-access-server/internal/authnz/authconfig"
	"github.com/freifunkMUC/wg-access-server/internal/authnz/authsession"
	"github.com/freifunkMUC/wg-access-server/internal/config"
	"github.com/freifunkMUC/wg-access-server/internal/devices"
	"github.com/freifunkMUC/wg-access-server/internal/storage"
	"github.com/freifunkMUC/wg-access-server/internal/websessions"
	"github.com/freifunkMUC/wg-access-server/proto/proto"
	"github.com/freifunkMUC/wg-access-server/proto/proto/protoconnect"
)

// hookedTokens is a token storage that lets a test act at the two moments a
// revocation and a new token can cross.
type hookedTokens struct {
	storage.Storage
	afterSave   func()
	afterDelete func()
}

func (h *hookedTokens) SaveToken(token *storage.APIToken) error {
	err := h.Storage.SaveToken(token)
	if h.afterSave != nil {
		h.afterSave()
	}
	return err
}

func (h *hookedTokens) DeleteTokensForOwner(owner string) (int, error) {
	deleted, err := h.Storage.DeleteTokensForOwner(owner)
	if h.afterDelete != nil {
		h.afterDelete()
	}
	return deleted, err
}

// checkedServices returns the services wired the way the server wires them,
// with real sessions and tokens to ask.
func checkedServices(t *testing.T, s storage.Storage, disabled func(string) (bool, error)) *Services {
	t.Helper()
	// the provider of signedIn, as one that is not configured is refused
	conf := &config.AppConfig{Auth: authconfig.AuthConfig{ProviderConfig: authconfig.ProviderConfig{OIDC: &authconfig.OIDCConfig{Name: "test"}}}}
	claims := authnz.ClaimsMiddleware(conf, disabled)
	return &Services{
		Config:        conf,
		DeviceManager: devices.New(noopWireGuardInterface{}, s, "10.44.0.0/24", ""),
		Tokens:        apitokens.New(s, claims),
		Sessions:      websessions.New(s, time.Hour),
		Claims:        claims,
		Wg:            noopWireGuardInterface{},
	}
}

// signedIn starts a session and returns the context the middleware would
// hand to the API for a request that carries its cookie.
func signedIn(t *testing.T, sessions *websessions.Manager, subject string) (context.Context, *authsession.AuthSession) {
	t.Helper()
	who := &authsession.Identity{Provider: "test", Subject: subject, Name: subject}
	id, err := sessions.Create(who, httptest.NewRequest(http.MethodGet, "/", nil))
	if err != nil {
		t.Fatal(err)
	}
	session := &authsession.AuthSession{Identity: who, ID: id}
	return authsession.SetIdentityCtx(context.Background(), session), session
}

func userDisabledIn(s storage.Storage) func(string) (bool, error) {
	return func(subject string) (bool, error) {
		user, err := s.GetUser(subject)
		if errors.Is(err, storage.ErrUserNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return user.Disabled, nil
	}
}

// The middleware lets a request in when its headers arrive. Its body can
// follow half a minute later, and what the request may do is decided by then:
// a session that was ended, a token that was revoked or a user whose access
// was taken away in between must not get the request through.
func TestARequestIsAskedAgainOnceItsMessageIsRead(t *testing.T) {
	for _, tc := range []struct {
		name string
		// withToken makes the request one of an API token
		withToken bool
		// meanwhile is what happens between the middleware and the body
		meanwhile func(t *testing.T, s storage.Storage, services *Services, tokenID string)
		disabled  func(s storage.Storage) func(string) (bool, error)
		want      connect.Code
	}{
		{name: "nothing happened", want: 0},
		{name: "nothing happened, with a token", withToken: true, want: 0},
		{
			name: "the session was ended",
			meanwhile: func(t *testing.T, _ storage.Storage, services *Services, _ string) {
				if _, err := services.Sessions.EndAllForOwner("alice"); err != nil {
					t.Error(err)
				}
			},
			want: connect.CodeUnauthenticated,
		},
		{
			name:      "the token was revoked",
			withToken: true,
			meanwhile: func(t *testing.T, _ storage.Storage, services *Services, _ string) {
				if _, err := services.Tokens.DeleteForOwner("alice"); err != nil {
					t.Error(err)
				}
			},
			want: connect.CodeUnauthenticated,
		},
		{
			name: "the access of the user was revoked",
			meanwhile: func(t *testing.T, s storage.Storage, _ *Services, _ string) {
				if err := s.SetUserDisabled("alice", true); err != nil {
					t.Error(err)
				}
			},
			want: connect.CodePermissionDenied,
		},
		{
			name:      "the access of the owner of the token was revoked",
			withToken: true,
			meanwhile: func(t *testing.T, s storage.Storage, _ *Services, _ string) {
				if err := s.SetUserDisabled("alice", true); err != nil {
					t.Error(err)
				}
			},
			want: connect.CodePermissionDenied,
		},
		{
			name: "whether the user still has access cannot be told",
			disabled: func(storage.Storage) func(string) (bool, error) {
				return func(string) (bool, error) { return false, errors.New("the database is away") }
			},
			want: connect.CodeInternal,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := storage.NewMemoryStorage()
			disabled := userDisabledIn(s)
			if tc.disabled != nil {
				disabled = tc.disabled(s)
			}
			services := checkedServices(t, s, disabled)
			_, session := signedIn(t, services.Sessions, "alice")

			tokenID := ""
			if tc.withToken {
				// made without the claims check, which one of the cases fails
				_, token, err := apitokens.New(s, nil).Create(session.Identity, "script", nil)
				if err != nil {
					t.Error(err)
				}
				tokenID = token.ID
				session = &authsession.AuthSession{Identity: session.Identity, APIToken: token.ID}
			}

			api := Router(services)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// the middleware has let the request in; the rest happens
				// before its message is read
				if tc.meanwhile != nil {
					tc.meanwhile(t, s, services, tokenID)
				}
				api.ServeHTTP(w, r.WithContext(authsession.SetIdentityCtx(r.Context(), session)))
			}))
			t.Cleanup(server.Close)

			client := protoconnect.NewDevicesClient(http.DefaultClient, server.URL)
			_, err := client.AddDevice(context.Background(), connect.NewRequest(&proto.AddDeviceReq{
				Name: "laptop", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			}))

			if tc.want == 0 {
				if err != nil {
					t.Fatalf("a request of somebody who is still signed in was refused: %v", err)
				}
				return
			}
			if connect.CodeOf(err) != tc.want {
				t.Fatalf("got %v, want the code %v", err, tc.want)
			}
			left, listErr := s.List("alice")
			if listErr != nil {
				t.Fatal(listErr)
			}
			if len(left) != 0 {
				t.Errorf("the refused request added %d device(s)", len(left))
			}
		})
	}
}

// A request to add a device waits for the allocation lock, and whoever sent
// it can lose their access while it waits. It is asked again under the lock,
// so the device is not added once the lock is free.
func TestAWaitingAddDeviceIsRefusedOnceTheSessionEnded(t *testing.T) {
	s := storage.NewMemoryStorage()
	services := checkedServices(t, s, userDisabledIn(s))
	service := &DeviceService{DeviceManager: services.DeviceManager, StillAllowed: services.stillAllowed()}
	ctx, _ := signedIn(t, services.Sessions, "alice")

	held := make(chan struct{})
	free := make(chan struct{})
	go func() {
		_ = s.WithAllocationLock(func() error {
			close(held)
			<-free
			return nil
		})
	}()
	<-held

	added := make(chan error, 1)
	go func() {
		_, err := service.AddDevice(ctx, connect.NewRequest(&proto.AddDeviceReq{
			Name: "laptop", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		}))
		added <- err
	}()
	time.Sleep(50 * time.Millisecond)

	if _, err := services.Sessions.EndAllForOwner("alice"); err != nil {
		t.Fatal(err)
	}
	close(free)

	if err := <-added; connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("got %v, want the request refused as no longer signed in", err)
	}
	left, err := s.List("alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Errorf("the waiting request added %d device(s) after the session ended", len(left))
	}
}

// A token whose session ended while it was being made is not handed out, and
// not kept.
func TestCreateTokenHandsOutNothingOnceTheSessionEnded(t *testing.T) {
	s := storage.NewMemoryStorage()
	services := checkedServices(t, s, userDisabledIn(s))
	hooked := &hookedTokens{Storage: s}
	service := &TokenService{Tokens: apitokens.New(hooked, nil), Enabled: true, StillAllowed: services.stillAllowed()}
	ctx, _ := signedIn(t, services.Sessions, "alice")

	hooked.afterSave = func() {
		if _, err := services.Sessions.EndAllForOwner("alice"); err != nil {
			t.Error(err)
		}
	}

	res, err := service.CreateToken(ctx, connect.NewRequest(&proto.CreateTokenReq{Name: "kept"}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("got %v, want the request refused as no longer signed in", err)
	}
	if res != nil {
		t.Error("a secret was handed out")
	}
	left, err := s.ListTokens("alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Errorf("%d token(s) are left of a session that ended", len(left))
	}
}

// Deleting a user and revoking their access end the sessions before they
// revoke the tokens. The other way round, a session that is still good makes
// a token right after the tokens were collected, and that token stays.
func TestTakingAccessAwayEndsTheSessionsBeforeTheTokens(t *testing.T) {
	for name, act := range map[string]func(service *UserService, admin context.Context) error{
		"delete user": func(service *UserService, admin context.Context) error {
			_, err := service.DeleteUser(admin, connect.NewRequest(&proto.DeleteUserReq{Name: "alice"}))
			return err
		},
		"revoke access": func(service *UserService, admin context.Context) error {
			_, err := service.RevokeAccess(admin, connect.NewRequest(&proto.RevokeAccessReq{Name: "alice"}))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := storage.NewMemoryStorage()
			// no claims check: the order alone has to hold
			services := checkedServices(t, s, nil)
			hooked := &hookedTokens{Storage: s}
			tokens := apitokens.New(hooked, nil)
			tokenService := &TokenService{Tokens: tokens, Enabled: true, StillAllowed: services.stillAllowed()}
			userService := &UserService{DeviceManager: services.DeviceManager, Tokens: tokens, Sessions: services.Sessions}
			ctx, _ := signedIn(t, services.Sessions, "alice")

			// what a request of alice does the moment her tokens are gone
			hooked.afterDelete = func() {
				_, _ = tokenService.CreateToken(ctx, connect.NewRequest(&proto.CreateTokenReq{Name: "kept"}))
			}

			if err := act(userService, userContext("admin", true)); err != nil {
				t.Fatal(err)
			}

			left, err := s.ListTokens("alice")
			if err != nil {
				t.Fatal(err)
			}
			if len(left) != 0 {
				t.Errorf("%d token(s) of alice were made after her tokens were revoked", len(left))
			}
		})
	}
}
