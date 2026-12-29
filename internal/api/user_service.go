package api

import (
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect"
	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/freifunkMUC/wg-access-server/internal/apitokens"
	"github.com/freifunkMUC/wg-access-server/internal/audit"
	"github.com/freifunkMUC/wg-access-server/internal/authnz/authconfig"
	"github.com/freifunkMUC/wg-access-server/internal/authnz/authsession"
	"github.com/freifunkMUC/wg-access-server/internal/devices"
	"github.com/freifunkMUC/wg-access-server/internal/storage"
	"github.com/freifunkMUC/wg-access-server/internal/users"
	"github.com/freifunkMUC/wg-access-server/internal/websessions"
	"github.com/freifunkMUC/wg-access-server/proto/proto"
)

type UserService struct {
	DeviceManager *devices.DeviceManager
	// Passwords changes a password somebody set for themselves. It is nil
	// when no built-in provider is configured, and then there is nothing to
	// change here.
	Passwords *users.Passwords
	// TwoFactor is the second factor of the built-in sign-in, nil for the
	// same reason.
	TwoFactor *users.TwoFactor
	// Passkeys are the other second factor, nil for the same reason.
	Passkeys *users.Passkeys
	// Tokens is nil in tests that do not care about them.
	Tokens *apitokens.Manager
	// Sessions is nil in tests that do not care about them.
	Sessions *websessions.Manager
}

func (d *UserService) ListUsers(ctx context.Context, _ *connect.Request[proto.ListUsersReq]) (*connect.Response[proto.ListUsersRes], error) {
	user, err := authsession.CurrentUser(ctx)
	if err != nil {
		return nil, errNotAuthenticated()
	}

	if !user.Claims.IsAdmin() {
		return nil, errNotAdmin()
	}

	users, err := d.DeviceManager.ListUsers()
	if err != nil {
		return nil, internalError(ctx, err, "failed to retrieve users")
	}

	return connect.NewResponse(&proto.ListUsersRes{
		Items: mapUsers(users),
	}), nil
}

func (d *UserService) DeleteUser(ctx context.Context, request *connect.Request[proto.DeleteUserReq]) (*connect.Response[emptypb.Empty], error) {
	req := request.Msg
	user, err := authsession.CurrentUser(ctx)
	if err != nil {
		return nil, errNotAuthenticated()
	}

	if !user.Claims.IsAdmin() {
		return nil, errNotAdmin()
	}

	// Deleting somebody forgets their second factor and the password they
	// set, and the configured password signs them in again. That is what an
	// API token may not do to anybody (see ResetTwoFactor), so a token only
	// deletes users who have neither - everybody of an identity provider.
	if authsession.APIToken(ctx) != "" && d.TwoFactor != nil {
		guarded, err := d.TwoFactor.Guards(req.Name)
		if err != nil {
			return nil, internalError(ctx, err, "failed to delete user")
		}
		if guarded {
			return nil, connect.NewError(connect.CodePermissionDenied,
				errors.New("this user has a second factor or a password of their own, which an API token cannot remove: delete them in the web UI"))
		}
	}

	// The ways in first: the sessions and the tokens are access, the devices
	// are what it is for. In this order, because each can make the next: a
	// session makes tokens, and both add devices. What makes something is
	// gone before the things it made are collected, so nothing is made
	// behind the collection. The tokens are revoked even while tokens are
	// disabled, so that enabling them again cannot bring back the tokens of a
	// deleted user.
	if d.Sessions != nil {
		if _, err := d.Sessions.EndAllForOwner(req.Name); err != nil {
			return nil, internalError(ctx, err, "failed to delete user")
		}
	}

	if d.Tokens != nil {
		if _, err := d.Tokens.DeleteForOwner(req.Name); err != nil {
			return nil, internalError(ctx, err, "failed to delete user")
		}
	}

	if err := d.DeviceManager.DeleteDevicesForUser(req.Name); err != nil {
		return nil, internalError(ctx, err, "failed to delete user")
	}

	// Last, so that a failure here leaves a user without access rather than
	// access without a user.
	if err := d.DeviceManager.ForgetUser(req.Name); err != nil {
		return nil, internalError(ctx, err, "failed to delete user")
	}

	audit.Log(ctx, audit.UserDelete, logrus.Fields{"target_user": req.Name})

	return connect.NewResponse(&emptypb.Empty{}), nil
}

// RevokeAccess takes somebody's access away without deleting anything: their
// devices are blocked, their API tokens revoked and their sessions ended. It
// is what an admin reaches for when a person leaves or a laptop is lost and
// deleting the user would be too much - the devices keep their keys and
// addresses, so lifting a block gives the access back without anybody
// setting up their client anew. The person is kept from signing in until then.
func (d *UserService) RevokeAccess(ctx context.Context, request *connect.Request[proto.RevokeAccessReq]) (*connect.Response[proto.RevokeAccessRes], error) {
	req := request.Msg
	user, err := authsession.CurrentUser(ctx)
	if err != nil {
		return nil, errNotAuthenticated()
	}

	if !user.Claims.IsAdmin() {
		return nil, errNotAdmin()
	}

	if req.GetName() == user.Subject {
		// It would work - and sign the admin out mid-action, with their own
		// devices blocked. Whoever wants that can block their devices one by
		// one and sign out.
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			errors.New("this would take your own access away: block your devices and sign out instead"))
	}

	// The ways in first, as in DeleteUser: a session or a token that survives
	// until the devices are blocked is a way back in. The tokens go even
	// while tokens are disabled, so that enabling them again cannot hand a
	// revoked user a way in.
	res := &proto.RevokeAccessRes{}

	// The sign-in first of all: without it the person gets a new session the
	// moment this one ends, and with it new devices.
	if err := d.DeviceManager.DisableUser(req.GetName()); err != nil {
		return nil, internalError(ctx, err, "failed to revoke the access of the user")
	}

	// the sessions before the tokens they can make, as in DeleteUser
	if d.Sessions != nil {
		ended, err := d.Sessions.EndAllForOwner(req.GetName())
		if err != nil {
			return nil, internalError(ctx, err, "failed to revoke the access of the user")
		}
		res.SessionsEnded = int32(ended)
	}

	if d.Tokens != nil {
		deleted, err := d.Tokens.DeleteForOwner(req.GetName())
		if err != nil {
			return nil, internalError(ctx, err, "failed to revoke the access of the user")
		}
		res.TokensDeleted = int32(deleted)
	}

	blocked, err := d.DeviceManager.BlockDevicesForUser(req.GetName())
	if err != nil {
		return nil, internalError(ctx, err, "failed to revoke the access of the user")
	}
	res.DevicesBlocked = int32(blocked)

	audit.Log(ctx, audit.UserRevoke, logrus.Fields{
		"target_user":     req.GetName(),
		"devices_blocked": res.GetDevicesBlocked(),
		"tokens_deleted":  res.GetTokensDeleted(),
		"sessions_ended":  res.GetSessionsEnded(),
	})

	return connect.NewResponse(res), nil
}

// minPasswordLength is what a password set here has to be. Long enough to be
// worth the bcrypt round, short enough that people do not write it down; the
// configured entries are not checked against it, because those are an admin's
// business and not ours to refuse at sign-in.
const minPasswordLength = 10

// maxPasswordBytes is all that bcrypt, which stores the password, takes.
const maxPasswordBytes = 72

// ChangePassword replaces the password of whoever is asking. Only the built-in
// providers have one to change - with an identity provider the password is
// theirs - and only the person themselves can: an admin who wants somebody out
// revokes their access, which does not need their password.
//
// The other sessions end with it, and the API tokens are revoked. Whoever knew
// the old password may have made either, and a password change that leaves
// them signed in changes nothing for them.
func (d *UserService) ChangePassword(ctx context.Context, request *connect.Request[proto.ChangePasswordReq]) (*connect.Response[proto.ChangePasswordRes], error) {
	req := request.Msg
	user, err := authsession.CurrentUser(ctx)
	if err != nil {
		return nil, errNotAuthenticated()
	}
	if err := refuseAPIToken(ctx); err != nil {
		return nil, err
	}

	if d.Passwords == nil || !authconfig.HasPassword(user.Provider) {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			errors.New("this account's password is not kept here: change it where you sign in"))
	}

	if len(req.GetNewPassword()) < minPasswordLength {
		return nil, connect.NewError(connect.CodeInvalidArgument,
			fmt.Errorf("the new password has to be at least %d characters", minPasswordLength))
	}
	// Said here: the hash refuses a longer one, and that was an internal error.
	if len(req.GetNewPassword()) > maxPasswordBytes {
		return nil, connect.NewError(connect.CodeInvalidArgument,
			fmt.Errorf("the new password can be at most %d bytes long", maxPasswordBytes))
	}

	if err := d.Passwords.Change(user.Subject, req.GetCurrentPassword(), req.GetNewPassword()); err != nil {
		if errors.Is(err, users.ErrTooManyAttempts) {
			return nil, errTooManyWrongPasswords()
		}
		if errors.Is(err, users.ErrWrongPassword) {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("that is not your current password"))
		}
		if errors.Is(err, users.ErrNoPasswordHere) {
			return nil, connect.NewError(connect.CodeFailedPrecondition,
				errors.New("this account is not one the server keeps a password for"))
		}
		return nil, internalError(ctx, err, "failed to change the password")
	}

	// Whoever knew the old password may be holding a session or a token
	// made with it.
	ended, deleted := d.signOutElsewhere(ctx, user.Subject, "a password change")

	audit.Log(ctx, audit.UserPassword, logrus.Fields{"sessions_ended": ended, "tokens_deleted": deleted})

	return connect.NewResponse(&proto.ChangePasswordRes{SessionsEnded: int32(ended)}), nil
}

// signOutElsewhere ends the other sessions of a user - whoever is asking, or
// the person an admin helps - and revokes their API tokens: what the password
// alone opened, once the password changed or stopped being enough. The session
// asking stays - signing somebody out of the page they are on to tell them it
// worked helps nobody.
//
// The sessions go first, so that none of them is left to make a token after
// the tokens are gone. The change itself is done by the time this runs, so a
// failure is logged rather than returned: saying it failed would be worse than
// saying that one part of it did not.
func (d *UserService) signOutElsewhere(ctx context.Context, subject string, after string) (ended int, deleted int) {
	var err error
	if d.Sessions != nil {
		keep := ""
		if session, err := d.Sessions.Find(authsession.CurrentSessionID(ctx)); err == nil {
			keep = session.ID
		}
		if ended, err = d.Sessions.EndOthers(subject, keep); err != nil {
			logrus.Error(fmt.Errorf("failed to end the other sessions after %s: %w", after, err))
		}
	}
	if d.Tokens != nil {
		if deleted, err = d.Tokens.DeleteForOwner(subject); err != nil {
			logrus.Error(fmt.Errorf("failed to revoke the API tokens after %s: %w", after, err))
		}
	}
	return ended, deleted
}

// verifyPassword asks for the password of whoever is asking, before something
// is done that a session alone must not be able to do.
func (d *UserService) verifyPassword(ctx context.Context, subject string, password string) error {
	if d.Passwords == nil {
		return connect.NewError(connect.CodeFailedPrecondition,
			errors.New("this account's password is not kept here"))
	}
	if err := d.Passwords.Verify(subject, password); err != nil {
		switch {
		case errors.Is(err, users.ErrTooManyAttempts):
			return errTooManyWrongPasswords()
		case errors.Is(err, users.ErrWrongPassword):
			return connect.NewError(connect.CodePermissionDenied, errors.New("that is not your password"))
		case errors.Is(err, users.ErrNoPasswordHere):
			return connect.NewError(connect.CodeFailedPrecondition, err)
		}
		return internalError(ctx, err, "failed to check the password")
	}
	return nil
}

// twoFactorFor returns the second factor of whoever is asking, or the reason
// they have none to speak of.
func (d *UserService) twoFactorFor(ctx context.Context) (*authsession.Identity, error) {
	user, err := authsession.CurrentUser(ctx)
	if err != nil {
		return nil, errNotAuthenticated()
	}
	if err := refuseAPIToken(ctx); err != nil {
		return nil, err
	}
	if d.TwoFactor == nil || !authconfig.HasPassword(user.Provider) {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			errors.New("this account signs in through an identity provider: set up a second factor there"))
	}
	if user.Provider != authconfig.SimpleAuthProvider {
		return nil, errNoSecondFactorHere()
	}
	return user, nil
}

// StartTwoFactor hands out a secret for an authenticator app. Nothing is
// asked of the user until they confirm it with a code, so a QR code somebody
// walked away from locks nobody out.
func (d *UserService) StartTwoFactor(ctx context.Context, _ *connect.Request[proto.StartTwoFactorReq]) (*connect.Response[proto.StartTwoFactorRes], error) {
	user, err := d.twoFactorFor(ctx)
	if err != nil {
		return nil, err
	}

	account := user.Name
	if account == "" {
		account = user.Subject
	}

	secret, uri, err := d.TwoFactor.Start(user.Subject, account)
	if err != nil {
		if errors.Is(err, users.ErrTwoFactorSet) {
			return nil, connect.NewError(connect.CodeFailedPrecondition,
				errors.New("this account already has a second factor: turn it off first"))
		}
		return nil, internalError(ctx, err, "failed to start the two-factor setup")
	}

	return connect.NewResponse(&proto.StartTwoFactorRes{Secret: secret, Uri: uri}), nil
}

// ConfirmTwoFactor turns it on, once a code from the app proves the app has
// the secret, and returns the recovery codes - the only time they exist
// outside the person's own hands.
//
// Whoever turns it on wants the password to be not enough, so the other
// sessions end and the API tokens are revoked: they were opened with the
// password alone. It asks for the password, so that a session somebody else
// holds cannot turn it on and lock the owner out.
func (d *UserService) ConfirmTwoFactor(ctx context.Context, request *connect.Request[proto.ConfirmTwoFactorReq]) (*connect.Response[proto.ConfirmTwoFactorRes], error) {
	user, err := d.twoFactorFor(ctx)
	if err != nil {
		return nil, err
	}

	if err := d.verifyPassword(ctx, user.Subject, request.Msg.GetPassword()); err != nil {
		return nil, err
	}

	codes, err := d.TwoFactor.Confirm(user.Subject, request.Msg.GetCode())
	if err != nil {
		switch {
		case errors.Is(err, users.ErrWrongCode):
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("that code is not right"))
		case errors.Is(err, users.ErrNoTwoFactor):
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("start the setup first"))
		case errors.Is(err, users.ErrTwoFactorSet):
			return nil, connect.NewError(connect.CodeFailedPrecondition,
				errors.New("this account already has a second factor"))
		}
		return nil, internalError(ctx, err, "failed to turn the second factor on")
	}

	ended, deleted := d.signOutElsewhere(ctx, user.Subject, "turning the second factor on")

	audit.Log(ctx, audit.UserTwoFactor, logrus.Fields{
		"enabled":        true,
		"sessions_ended": ended,
		"tokens_deleted": deleted,
	})

	return connect.NewResponse(&proto.ConfirmTwoFactorRes{RecoveryCodes: codes}), nil
}

// DisableTwoFactor turns it off. It asks for the password, so that a browser
// somebody left signed in is not enough to take it away.
func (d *UserService) DisableTwoFactor(ctx context.Context, request *connect.Request[proto.DisableTwoFactorReq]) (*connect.Response[emptypb.Empty], error) {
	user, err := d.twoFactorFor(ctx)
	if err != nil {
		return nil, err
	}

	if err := d.TwoFactor.Disable(user.Subject, request.Msg.GetPassword()); err != nil {
		if errors.Is(err, users.ErrTooManyAttempts) {
			return nil, errTooManyWrongPasswords()
		}
		if errors.Is(err, users.ErrWrongPassword) {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("that is not your password"))
		}
		if errors.Is(err, users.ErrNoTwoFactor) {
			return nil, connect.NewError(connect.CodeFailedPrecondition,
				errors.New("no authenticator app is set up; a passkey is removed in the list of passkeys"))
		}
		return nil, internalError(ctx, err, "failed to turn the second factor off")
	}

	audit.Log(ctx, audit.UserTwoFactor, logrus.Fields{"enabled": false})

	return connect.NewResponse(&emptypb.Empty{}), nil
}

// ResetTwoFactor takes somebody's second factor away, for an admin helping a
// person whose phone is gone. Their password then signs them in again, so it
// is as much trust as handing out a password - and it is recorded as such.
//
// An API token cannot do it, for the reason it cannot turn the factor off: a
// leaked admin token would strip the second factor of anybody and then only
// need their password.
//
// The person's sessions end and their API tokens are revoked, as when they
// turn the second factor on: what the factor guarded is not trusted any more,
// and neither is whoever held a session or a token made with it.
func (d *UserService) ResetTwoFactor(ctx context.Context, request *connect.Request[proto.ResetTwoFactorReq]) (*connect.Response[emptypb.Empty], error) {
	user, err := authsession.CurrentUser(ctx)
	if err != nil {
		return nil, errNotAuthenticated()
	}
	if err := refuseAPIToken(ctx); err != nil {
		return nil, err
	}
	if !user.Claims.IsAdmin() {
		return nil, errNotAdmin()
	}
	if d.TwoFactor == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			errors.New("this server keeps no second factors"))
	}

	if err := d.TwoFactor.Reset(request.Msg.GetName()); err != nil {
		if errors.Is(err, users.ErrNoTwoFactor) || errors.Is(err, users.ErrNoPasswordHere) {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("this user has no second factor"))
		}
		return nil, internalError(ctx, err, "failed to remove the second factor")
	}

	// The admin's own session is not the person's, so this ends all of theirs
	// - unless the admin reset their own, which keeps the page they are on.
	ended, deleted := d.signOutElsewhere(ctx, request.Msg.GetName(), "resetting the second factor")

	audit.Log(ctx, audit.UserTwoFactorReset, logrus.Fields{
		"target_user":    request.Msg.GetName(),
		"sessions_ended": ended,
		"tokens_deleted": deleted,
	})

	return connect.NewResponse(&emptypb.Empty{}), nil
}

// NewRecoveryCodes replaces the recovery codes of whoever is asking with a
// fresh set, and returns them. They are shown once.
func (d *UserService) NewRecoveryCodes(ctx context.Context, request *connect.Request[proto.NewRecoveryCodesReq]) (*connect.Response[proto.NewRecoveryCodesRes], error) {
	user, err := d.twoFactorFor(ctx)
	if err != nil {
		return nil, err
	}

	left := d.TwoFactor.RecoveryCodesLeft(user.Subject)

	codes, err := d.TwoFactor.ReplaceRecoveryCodes(user.Subject, request.Msg.GetPassword())
	if err != nil {
		if errors.Is(err, users.ErrNoTwoFactor) {
			return nil, connect.NewError(connect.CodeFailedPrecondition,
				errors.New("this account has no authenticator app set up, so it has no recovery codes"))
		}
		if errors.Is(err, users.ErrTooManyAttempts) {
			return nil, errTooManyWrongPasswords()
		}
		if errors.Is(err, users.ErrWrongPassword) {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("that is not your password"))
		}
		if errors.Is(err, users.ErrNoPasswordHere) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, err)
		}
		return nil, internalError(ctx, err, "failed to replace the recovery codes")
	}

	audit.Log(ctx, audit.UserRecoveryCodes, logrus.Fields{"codes_left_before": left})

	return connect.NewResponse(&proto.NewRecoveryCodesRes{RecoveryCodes: codes}), nil
}

// ListPasskeys returns the passkeys of whoever is asking.
func (d *UserService) ListPasskeys(ctx context.Context, _ *connect.Request[proto.ListPasskeysReq]) (*connect.Response[proto.ListPasskeysRes], error) {
	user, err := d.passkeysFor(ctx)
	if err != nil {
		return nil, err
	}

	passkeys, err := d.Passkeys.List(user.Subject)
	if err != nil {
		return nil, internalError(ctx, err, "failed to list the passkeys")
	}

	items := []*proto.Passkey{}
	for _, passkey := range passkeys {
		items = append(items, &proto.Passkey{
			Id:         passkey.ID,
			Name:       storage.ValidText(passkey.Name),
			CreatedAt:  timeToTimestamp(&passkey.CreatedAt),
			LastUsedAt: timeToTimestamp(passkey.LastUsedAt),
		})
	}

	return connect.NewResponse(&proto.ListPasskeysRes{Items: items}), nil
}

// BeginPasskey hands the browser what it needs to make a credential.
func (d *UserService) BeginPasskey(ctx context.Context, _ *connect.Request[proto.BeginPasskeyReq]) (*connect.Response[proto.BeginPasskeyRes], error) {
	user, err := d.passkeysFor(ctx)
	if err != nil {
		return nil, err
	}
	if err := refuseAPIToken(ctx); err != nil {
		return nil, err
	}

	options, err := d.Passkeys.BeginRegistration(users.RequestFrom(ctx), user.Subject)
	if err != nil {
		return nil, internalError(ctx, err, "failed to start the passkey registration")
	}

	return connect.NewResponse(&proto.BeginPasskeyRes{Options: string(options)}), nil
}

// FinishPasskey stores what the browser made. The first passkey ends the other
// sessions and revokes the API tokens, as turning on the code from an app
// does: from now on the password alone is not enough. It asks for the password
// for the same reason that does.
func (d *UserService) FinishPasskey(ctx context.Context, request *connect.Request[proto.FinishPasskeyReq]) (*connect.Response[proto.Passkey], error) {
	user, err := d.passkeysFor(ctx)
	if err != nil {
		return nil, err
	}
	if err := refuseAPIToken(ctx); err != nil {
		return nil, err
	}

	// Before the challenge is used up: a wrong password leaves the
	// registration as it was.
	if err := d.verifyPassword(ctx, user.Subject, request.Msg.GetPassword()); err != nil {
		return nil, err
	}

	first := !d.Passkeys.Has(user.Subject)

	passkey, err := d.Passkeys.FinishRegistration(users.RequestFrom(ctx), user.Subject,
		request.Msg.GetName(), []byte(request.Msg.GetCredential()))
	if err != nil {
		if errors.Is(err, users.ErrNoChallenge) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, err)
		}
		if errors.Is(err, users.ErrPasskeyExists) {
			return nil, connect.NewError(connect.CodeAlreadyExists, err)
		}
		// What the browser sent was not accepted - that is the caller's
		// business, not an internal failure.
		logrus.Warn(fmt.Errorf("a passkey registration was refused: %w", err))
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("that passkey was not accepted"))
	}

	fields := logrus.Fields{"passkey": passkey.Name}
	if first {
		fields["sessions_ended"], fields["tokens_deleted"] = d.signOutElsewhere(ctx, user.Subject, "the first passkey")
	}
	audit.Log(ctx, audit.UserPasskeyAdd, fields)

	return connect.NewResponse(&proto.Passkey{
		Id:        passkey.ID,
		Name:      storage.ValidText(passkey.Name),
		CreatedAt: timeToTimestamp(&passkey.CreatedAt),
	}), nil
}

// RenamePasskey changes the name of one. Somebody else's is reported as
// missing, so that ids cannot be probed.
func (d *UserService) RenamePasskey(ctx context.Context, request *connect.Request[proto.RenamePasskeyReq]) (*connect.Response[proto.Passkey], error) {
	user, err := d.passkeysFor(ctx)
	if err != nil {
		return nil, err
	}
	if err := refuseAPIToken(ctx); err != nil {
		return nil, err
	}

	passkey, err := d.Passkeys.Rename(user.Subject, request.Msg.GetId(), request.Msg.GetName())
	if err != nil {
		if errors.Is(err, users.ErrNoPasskey) {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("no such passkey"))
		}
		return nil, internalError(ctx, err, "failed to rename the passkey")
	}

	audit.Log(ctx, audit.UserPasskeyRename, logrus.Fields{"passkey": passkey.Name})

	return connect.NewResponse(&proto.Passkey{
		Id:         passkey.ID,
		Name:       storage.ValidText(passkey.Name),
		CreatedAt:  timeToTimestamp(&passkey.CreatedAt),
		LastUsedAt: timeToTimestamp(passkey.LastUsedAt),
	}), nil
}

// DeletePasskey removes one. Somebody else's is reported as missing, so that
// ids cannot be probed.
func (d *UserService) DeletePasskey(ctx context.Context, request *connect.Request[proto.DeletePasskeyReq]) (*connect.Response[emptypb.Empty], error) {
	user, err := d.passkeysFor(ctx)
	if err != nil {
		return nil, err
	}
	if err := refuseAPIToken(ctx); err != nil {
		return nil, err
	}

	// The password, as for adding one and for turning the codes off: a
	// session alone - a browser left signed in, a cookie that got out - must
	// not be enough to take a second factor away. A request without one is
	// from a page loaded before this was asked, and is not a wrong guess.
	if request.Msg.GetPassword() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument,
			errors.New("your password is needed to remove a passkey: reload the page and try again"))
	}
	if err := d.verifyPassword(ctx, user.Subject, request.Msg.GetPassword()); err != nil {
		return nil, err
	}

	if err := d.Passkeys.Delete(user.Subject, request.Msg.GetId()); err != nil {
		if errors.Is(err, users.ErrNoPasskey) {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("no such passkey"))
		}
		return nil, internalError(ctx, err, "failed to delete the passkey")
	}

	audit.Log(ctx, audit.UserPasskeyDelete, logrus.Fields{"passkey": request.Msg.GetId()})

	return connect.NewResponse(&emptypb.Empty{}), nil
}

// passkeysFor returns who is asking, or the reason they have no passkeys to
// speak of.
func (d *UserService) passkeysFor(ctx context.Context) (*authsession.Identity, error) {
	user, err := authsession.CurrentUser(ctx)
	if err != nil {
		return nil, errNotAuthenticated()
	}
	if d.Passkeys == nil || !authconfig.HasPassword(user.Provider) {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			errors.New("this account signs in through an identity provider: its passkeys belong there"))
	}
	if user.Provider != authconfig.SimpleAuthProvider {
		return nil, errNoSecondFactorHere()
	}
	return user, nil
}

// refuseAPIToken refuses a request made with an API token what is the
// account's own business: the password, the second factors and the sessions.
// A token is for scripts, and one that leaked must not become the account.
func refuseAPIToken(ctx context.Context) error {
	if authsession.APIToken(ctx) != "" {
		return connect.NewError(connect.CodePermissionDenied,
			errors.New("an API token cannot manage the account: do this in the web UI"))
	}
	return nil
}

// errTooManyWrongPasswords answers a password that was not checked, because
// too many wrong ones came before it.
func errTooManyWrongPasswords() error {
	return connect.NewError(connect.CodeResourceExhausted,
		errors.New("too many wrong passwords: wait a few minutes before you try again"))
}

// errNoSecondFactorHere refuses a second factor to somebody signed in with
// basic auth, which has nowhere to ask for one: the password would still sign
// them in alone.
func errNoSecondFactorHere() error {
	return connect.NewError(connect.CodeFailedPrecondition,
		errors.New("basic auth cannot ask for a second factor: sign in with the password form to set one up"))
}

func mapUser(u *devices.User) *proto.User {
	return &proto.User{
		Name:          u.Name,
		DisplayName:   storage.ValidText(u.DisplayName),
		LastLogin:     timeToTimestamp(u.LastLogin),
		Policies:      u.Policies,
		TwoFactor:     u.TwoFactor,
		AccessRevoked: u.AccessRevoked,
	}
}

func mapUsers(users []*devices.User) []*proto.User {
	items := []*proto.User{}
	for _, u := range users {
		items = append(items, mapUser(u))
	}
	return items
}
