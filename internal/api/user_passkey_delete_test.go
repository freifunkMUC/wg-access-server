package api

import (
	"testing"

	"connectrpc.com/connect"

	"github.com/freifunkMUC/wg-access-server/proto/proto"
)

// Removing a passkey can take the second factor away, as turning the codes
// off does, so it asks for the password as well: a session alone - a browser
// left signed in, a cookie that got out - must not be enough.
func TestRemovingAPasskeyNeedsThePassword(t *testing.T) {
	a := newAccount(t)
	ctx := a.signIn(t, "alice")
	registerPasskey(t, a.service, ctx)

	passkeys, err := a.service.Passkeys.List("alice")
	if err != nil || len(passkeys) != 1 {
		t.Fatalf("passkeys = %v, %v", passkeys, err)
	}
	id := passkeys[0].ID
	remove := func(password string) error {
		_, err := a.service.DeletePasskey(ctx, connect.NewRequest(&proto.DeletePasskeyReq{Id: id, Password: password}))
		return err
	}

	// A page loaded before the password was asked for sends none. That is
	// not a guess at it, however often it happens.
	for range 10 {
		if code := connect.CodeOf(remove("")); code != connect.CodeInvalidArgument {
			t.Fatalf("without a password: %v, want invalid_argument", code)
		}
	}
	if code := connect.CodeOf(remove("not-the-password")); code != connect.CodePermissionDenied {
		t.Errorf("with a wrong password: %v, want permission_denied", code)
	}
	if !a.service.Passkeys.Has("alice") {
		t.Fatal("the passkey was removed without the password")
	}

	if err := remove(configuredPassword); err != nil {
		t.Fatalf("with the password: %v", err)
	}
	if a.service.Passkeys.Has("alice") {
		t.Error("the passkey is still there")
	}
}

// Somebody else's passkey stays "no such passkey" for whoever knows their own
// password, so that ids cannot be probed.
func TestRemovingSomebodyElsesPasskey(t *testing.T) {
	a := newAccount(t)
	registerPasskey(t, a.service, a.signIn(t, "alice"))
	passkeys, err := a.service.Passkeys.List("alice")
	if err != nil || len(passkeys) != 1 {
		t.Fatalf("passkeys = %v, %v", passkeys, err)
	}

	_, err = a.service.DeletePasskey(a.signIn(t, "bob"), connect.NewRequest(&proto.DeletePasskeyReq{Id: passkeys[0].ID, Password: configuredPassword}))
	if code := connect.CodeOf(err); code != connect.CodeNotFound {
		t.Errorf("bob removing alice's passkey: %v, want not_found", err)
	}
	if !a.service.Passkeys.Has("alice") {
		t.Error("bob removed alice's passkey")
	}
}
