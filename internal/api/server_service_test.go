package api

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/freifunkMUC/wg-access-server/internal/authnz/authsession"
	"github.com/freifunkMUC/wg-access-server/internal/branding"
	"github.com/freifunkMUC/wg-access-server/internal/config"
	"github.com/freifunkMUC/wg-access-server/internal/storage"
	"github.com/freifunkMUC/wg-access-server/internal/users"
	"github.com/freifunkMUC/wg-access-server/proto/proto"
)

func infoFor(t *testing.T, identity *authsession.Identity) *proto.InfoRes {
	t.Helper()
	cfg := &config.AppConfig{}
	cfg.VPN.CIDR = "10.44.0.0/24"
	service := &ServerService{Config: cfg, Wg: noopWireGuardInterface{}}
	ctx := authsession.SetIdentityCtx(context.Background(), &authsession.AuthSession{Identity: identity})

	res, err := service.Info(ctx, connect.NewRequest(&proto.InfoReq{}))
	if err != nil {
		t.Fatal(err)
	}
	return res.Msg
}

// The account menu names who is signed in and how; the web UI cannot know
// either without the server telling it.
func TestInfoCarriesTheIdentity(t *testing.T) {
	info := infoFor(t, &authsession.Identity{Subject: "alice", Provider: "example-oidc", Name: "Alice Example"})

	if info.Subject != "alice" || info.UserDisplayName != "Alice Example" || info.UserProvider != "example-oidc" {
		t.Errorf("subject %q, display name %q, provider %q: want alice, Alice Example, example-oidc",
			info.Subject, info.UserDisplayName, info.UserProvider)
	}
}

// A provider that gives no name leaves the field empty; the UI falls back to
// the subject.
func TestInfoLeavesAMissingDisplayNameEmpty(t *testing.T) {
	info := infoFor(t, &authsession.Identity{Subject: "bob", Provider: "simple"})

	if info.UserDisplayName != "" || info.Subject != "bob" {
		t.Errorf("display name %q, subject %q: want empty and bob", info.UserDisplayName, info.Subject)
	}
}

func TestInfoCarriesTheBranding(t *testing.T) {
	for _, tc := range []struct {
		colors config.BrandingColors
		want   *proto.Branding
	}{
		{config.BrandingColors{}, nil},
		{config.BrandingColors{Primary: "#1b5e20"}, &proto.Branding{PrimaryColor: "#1b5e20", SecondaryColor: "#1b5e20"}},
	} {
		look, err := branding.Load(config.BrandingConfig{Colors: tc.colors})
		if err != nil {
			t.Fatal(err)
		}
		if got := brandingInfo(look); got.GetPrimaryColor() != tc.want.GetPrimaryColor() ||
			got.GetSecondaryColor() != tc.want.GetSecondaryColor() || (got == nil) != (tc.want == nil) {
			t.Errorf("%+v: got %v, want %v", tc.colors, got, tc.want)
		}
	}
}

func TestInfoCarriesTheOwnPicture(t *testing.T) {
	const picture = "https://images.example.com/alice.png"
	info := infoFor(t, &authsession.Identity{Subject: "alice", Provider: "example-oidc", Picture: picture})

	if info.UserPictureUrl != picture {
		t.Errorf("picture %q, want %q", info.UserPictureUrl, picture)
	}
}

// A passkey makes the account one that is asked for a second factor, and the
// web UI took that for an authenticator app being set up. The two are told
// apart now.
func TestInfoTellsAPasskeyFromAnAuthenticatorApp(t *testing.T) {
	store := storage.NewMemoryStorage()
	if err := store.SaveUser(&storage.User{Subject: "alice", Provider: "simple", Name: "alice"}); err != nil {
		t.Fatal(err)
	}
	if err := store.AddPasskey(&storage.Passkey{ID: "one", Owner: "alice", Name: "A key", Data: []byte("{}"), CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	passkeys := users.NewPasskeys(store, users.RelyingPartyFromHost("vpn.example.com", true))
	twoFactor := users.NewTwoFactor(store, nil, "wg-access-server")
	twoFactor.UsePasskeys(passkeys)

	cfg := &config.AppConfig{}
	cfg.VPN.CIDR = "10.44.0.0/24"
	service := &ServerService{Config: cfg, Wg: noopWireGuardInterface{}, TwoFactor: twoFactor, Passkeys: passkeys}
	ctx := authsession.SetIdentityCtx(context.Background(),
		&authsession.AuthSession{Identity: &authsession.Identity{Subject: "alice", Provider: "simple"}})

	res, err := service.Info(ctx, connect.NewRequest(&proto.InfoReq{}))
	if err != nil {
		t.Fatal(err)
	}
	if info := res.Msg; !info.TwoFactorEnabled || info.AuthenticatorAppEnabled || info.Passkeys != 1 {
		t.Errorf("second factor %v, authenticator app %v, passkeys %d: want true, false, 1",
			info.TwoFactorEnabled, info.AuthenticatorAppEnabled, info.Passkeys)
	}
}
