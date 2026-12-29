package api

import (
	"context"
	"errors"

	"connectrpc.com/connect"

	"github.com/freifunkMUC/wg-access-server/internal/apitokens"
	"github.com/freifunkMUC/wg-access-server/internal/authnz"
	"github.com/freifunkMUC/wg-access-server/internal/authnz/authsession"
	"github.com/freifunkMUC/wg-access-server/internal/websessions"
)

// stillAllowed asks again what the middleware asked when the request arrived:
// does the session or the token still exist, and may its owner still come in.
//
// The middleware answers on the headers of a request. Its body can follow much
// later, and a request can wait for a lock, so a session that was ended, a
// token that was revoked or a user whose access was taken away in between
// would otherwise still get the request through - and with it a new device or
// a new token that outlives the revocation.
//
// It is nil without the sessions to ask, which is how the tests that put an
// identity into the context themselves use the services.
func (s *Services) stillAllowed() func(ctx context.Context) error {
	if s.Sessions == nil {
		return nil
	}
	return func(ctx context.Context) error {
		if id := authsession.APIToken(ctx); id != "" {
			if s.Tokens == nil {
				return errNoLongerSignedIn()
			}
			err := s.Tokens.StillValid(id)
			var forbidden *apitokens.ForbiddenError
			switch {
			case err == nil:
				return nil
			case errors.Is(err, apitokens.ErrInvalid), errors.Is(err, apitokens.ErrExpired):
				return errNoLongerSignedIn()
			case errors.As(err, &forbidden):
				return errNoLongerAllowed()
			default:
				return internalError(ctx, err, "failed to check the token")
			}
		}

		// Identity reads the session from storage; the one in the context is
		// what the middleware read earlier.
		identity, err := s.Sessions.Identity(authsession.CurrentSessionID(ctx))
		if errors.Is(err, websessions.ErrInvalid) {
			return errNoLongerSignedIn()
		}
		if err != nil {
			return internalError(ctx, err, "failed to check the session")
		}
		if s.Claims != nil {
			if err := s.Claims(identity); err != nil {
				var refused *authnz.LoginError
				if errors.As(err, &refused) {
					return errNoLongerAllowed()
				}
				// a failure to tell must not let the request through
				return internalError(ctx, err, "failed to check the session")
			}
		}
		return nil
	}
}

// stillAllowedInterceptor refuses a request whose session or token stopped
// being good between its arrival and the moment its message was read. Connect
// calls interceptors with the decoded message, so this runs after the body.
func stillAllowedInterceptor(check func(ctx context.Context) error) connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			if err := check(ctx); err != nil {
				return nil, err
			}
			return next(ctx, req)
		}
	}
}

func errNoLongerSignedIn() error {
	return connect.NewError(connect.CodeUnauthenticated, errors.New("this session or token is no longer valid - sign in again"))
}

func errNoLongerAllowed() error {
	return connect.NewError(connect.CodePermissionDenied, errors.New("this account has no access any more"))
}
