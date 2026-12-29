// Package api serves the Connect API the web UI and the API tokens talk to.
package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"connectrpc.com/connect"
	"github.com/freifunkMUC/wg-embed/pkg/wgembed"
	"github.com/gorilla/mux"

	"github.com/freifunkMUC/wg-access-server/internal/apitokens"
	"github.com/freifunkMUC/wg-access-server/internal/authnz/authsession"
	"github.com/freifunkMUC/wg-access-server/internal/branding"
	"github.com/freifunkMUC/wg-access-server/internal/config"
	"github.com/freifunkMUC/wg-access-server/internal/devices"
	"github.com/freifunkMUC/wg-access-server/internal/traces"
	"github.com/freifunkMUC/wg-access-server/internal/users"
	"github.com/freifunkMUC/wg-access-server/internal/websessions"
	"github.com/freifunkMUC/wg-access-server/proto/proto/protoconnect"
)

// maxRequestBytes bounds the size of a request message. The largest thing a
// client sends is a device name and a public key.
const maxRequestBytes = 1 << 20

type Services struct {
	Config        *config.AppConfig
	Branding      *branding.Branding
	DeviceManager *devices.DeviceManager
	Tokens        *apitokens.Manager
	Sessions      *websessions.Manager
	// Claims is the check every request passes in the middleware; the API
	// asks it again before it acts, see stillAllowed.
	Claims authsession.ClaimsMiddleware
	// Passwords is nil when no built-in provider is configured: there is then
	// no password here to change.
	Passwords *users.Passwords
	// TwoFactor is nil for the same reason.
	TwoFactor *users.TwoFactor
	// Passkeys is nil for the same reason.
	Passkeys *users.Passkeys
	Wg       wgembed.WireGuardInterface
}

// Router serves the API through connectrpc. Besides its own protocol, which
// the web UI uses, Connect speaks gRPC-Web - for a web UI loaded before an
// upgrade, and for other clients.
func Router(deps *Services) http.Handler {
	stillAllowed := deps.stillAllowed()
	interceptors := []connect.Interceptor{connect.UnaryInterceptorFunc(logInterceptor)}
	if stillAllowed != nil {
		// after the log interceptor, so that a refusal is logged like any other
		interceptors = append(interceptors, stillAllowedInterceptor(stillAllowed))
	}
	options := connect.WithHandlerOptions(
		connect.WithInterceptors(interceptors...),
		connect.WithRecover(recoverHandler),
		connect.WithReadMaxBytes(maxRequestBytes),
	)

	router := mux.NewRouter()
	for _, register := range []func() (string, http.Handler){
		func() (string, http.Handler) {
			return protoconnect.NewDevicesHandler(&DeviceService{DeviceManager: deps.DeviceManager, StillAllowed: stillAllowed}, options)
		},
		func() (string, http.Handler) {
			return protoconnect.NewUsersHandler(&UserService{
				DeviceManager: deps.DeviceManager,
				Tokens:        deps.Tokens,
				Sessions:      deps.Sessions,
				Passwords:     deps.Passwords,
				TwoFactor:     deps.TwoFactor,
				Passkeys:      deps.Passkeys,
			}, options)
		},
		func() (string, http.Handler) {
			return protoconnect.NewTokensHandler(&TokenService{Tokens: deps.Tokens, Enabled: deps.Config.EnableAPITokens, StillAllowed: stillAllowed}, options)
		},
		func() (string, http.Handler) {
			return protoconnect.NewSessionsHandler(&SessionService{Sessions: deps.Sessions}, options)
		},
		func() (string, http.Handler) {
			return protoconnect.NewServerHandler(&ServerService{
				Config:         deps.Config,
				Branding:       deps.Branding,
				Wg:             deps.Wg,
				DeviceManager:  deps.DeviceManager,
				PasswordChange: deps.Passwords != nil,
				TwoFactor:      deps.TwoFactor,
				Passkeys:       deps.Passkeys,
			}, options)
		},
	} {
		path, handler := register()
		router.PathPrefix(path).Handler(handler)
	}

	// Answers carry devices with their keys, sessions and recovery codes.
	// Neither a cache nor the browser's own history should keep them.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		router.ServeHTTP(w, r)
	})
}

// logInterceptor reports failures with the trace id of the request.
func logInterceptor(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		res, err := next(ctx, req)
		if err != nil {
			traces.Logger(ctx).WithField("procedure", req.Spec().Procedure).Warn(err)
		}
		return res, err
	}
}

// recoverHandler keeps a panic in one request from taking the connection
// down with it, and gives the client a trace id to quote.
func recoverHandler(ctx context.Context, spec connect.Spec, _ http.Header, p any) error {
	traces.Logger(ctx).WithField("procedure", spec.Procedure).Errorf("panic: %v", p)
	return connect.NewError(connect.CodeInternal, fmt.Errorf("internal error (trace = %s)", traces.TraceID(ctx)))
}

// Each request gets its own error: connect adds headers to an error's
// metadata, so one shared between requests would be written concurrently.

func errNotAuthenticated() error {
	return connect.NewError(connect.CodePermissionDenied, errors.New("not authenticated"))
}

func errNotAdmin() error {
	return connect.NewError(connect.CodePermissionDenied, errors.New("must be an admin"))
}

// internalError logs err, which can hold storage or schema details, and
// hands the client only what failed and the trace id to find it in the log.
func internalError(ctx context.Context, err error, what string) error {
	traces.Logger(ctx).Error(err)
	return connect.NewError(connect.CodeInternal, fmt.Errorf("%s (trace = %s)", what, traces.TraceID(ctx)))
}
