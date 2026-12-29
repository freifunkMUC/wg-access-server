package serve

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/freifunkMUC/wg-embed/pkg/wgembed"
	"github.com/gorilla/mux"
	"github.com/sirupsen/logrus"

	"github.com/freifunkMUC/wg-access-server/internal/api"
	"github.com/freifunkMUC/wg-access-server/internal/apitokens"
	"github.com/freifunkMUC/wg-access-server/internal/audit"
	"github.com/freifunkMUC/wg-access-server/internal/authnz"
	"github.com/freifunkMUC/wg-access-server/internal/authnz/authconfig"
	"github.com/freifunkMUC/wg-access-server/internal/authnz/authruntime"
	"github.com/freifunkMUC/wg-access-server/internal/authnz/authsession"
	"github.com/freifunkMUC/wg-access-server/internal/branding"
	"github.com/freifunkMUC/wg-access-server/internal/config"
	"github.com/freifunkMUC/wg-access-server/internal/devices"
	"github.com/freifunkMUC/wg-access-server/internal/metrics"
	"github.com/freifunkMUC/wg-access-server/internal/storage"
	"github.com/freifunkMUC/wg-access-server/internal/users"
	"github.com/freifunkMUC/wg-access-server/internal/web"
	"github.com/freifunkMUC/wg-access-server/internal/websessions"
)

// How long a client may take. Without these, a client that sends its request
// a byte at a time holds on to a connection for as long as it likes, and
// enough of them use up the server's connections for everybody else
// (Slowloris). Nothing the web UI sends or receives takes long: the requests
// are small, and no response is streamed.
const (
	readHeaderTimeout = 10 * time.Second
	readTimeout       = 30 * time.Second
	idleTimeout       = 2 * time.Minute
)

// writeTimeout ends a response whose client stopped reading it, which none of
// the above does. It runs from the start of the request, so it has to leave
// room for reading it, for a sign-in waiting its turn (a minute at most) and
// for sending the web UI over a slow line. A variable for the tests.
var writeTimeout = 5 * time.Minute

// newServer returns a server with the timeouts above.
func newServer(address string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              address,
		Handler:           handler,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
	}
}

// newRouter builds the web server: the endpoints anyone may reach, and
// behind the authentication middleware the API and the web UI.
// policiesOf returns the access policies the identity provider put somebody
// in, each of them once and in a fixed order: the value is compared against
// what is stored, and two logins that mean the same must look the same.
func policiesOf(identity *authsession.Identity) []string {
	seen := map[string]bool{}
	policies := []string{}
	for _, policy := range identity.Claims.Values(authsession.PolicyClaim) {
		if policy == "" || seen[policy] {
			continue
		}
		seen[policy] = true
		policies = append(policies, policy)
	}
	sort.Strings(policies)
	return policies
}

// recordLogin remembers somebody who signed in. A failure is logged and no
// more: the sign-in itself worked, and refusing it because of a write that is
// only needed later would be the worse outcome.
// twoFactorIssuer is the name an authenticator app shows beside the code. The
// external host tells two servers apart in a list of accounts; without one it
// is the product name, which is better than nothing.
func twoFactorIssuer(conf *config.AppConfig) string {
	if host := conf.ExternalHost; host != "" {
		return host
	}
	return "wg-access-server"
}

// storedPasswords lets the built-in providers check a password a user set for
// themselves. A user who never signed in simply has none - the configured
// entry then decides. A storage that cannot be read is not that case: the
// configured entry may be the very password somebody replaced.
type storedPasswords struct {
	storage storage.Storage
}

func (s storedPasswords) UserPassword(subject string) (string, string, error) {
	user, err := s.storage.GetUser(subject)
	if errors.Is(err, storage.ErrUserNotFound) || (err == nil && user == nil) {
		return "", "", nil
	}
	if err != nil {
		return "", "", err
	}
	return user.PasswordHash, user.PasswordFrom, nil
}

func recordLogin(storageBackend storage.Storage, deviceManager *devices.DeviceManager) func(*authsession.Identity) {
	return func(identity *authsession.Identity) {
		user := &storage.User{
			Subject:   identity.Subject,
			Provider:  identity.Provider,
			Name:      identity.Name,
			Email:     identity.Email,
			Policies:  strings.Join(policiesOf(identity), ", "),
			LastLogin: time.Now(),
		}
		if err := storageBackend.SaveUser(user); err != nil {
			logrus.Error(fmt.Errorf("failed to remember the user that signed in: %w", err))
			return
		}

		// The policies decide what this person's devices may reach, so the
		// firewall rules have to be built again. On Postgres the other
		// replicas hear about the write through the database; this is for
		// the one that took the sign-in, and for the backends that have no
		// way to tell anybody.
		deviceManager.Resync()
	}
}

// checkLogin refuses a sign-in whose subject is already somebody else's: a
// person who signed in through another provider. A device names its owner by
// the subject alone, and so do the users row, the policies and the DNS names,
// so two providers handing out the same subject would make two people one -
// whoever signs in second would get the devices of the first.
//
// The users row says which provider a subject came from. Somebody who signed
// in before the users were remembered has only their devices to say so. Basic
// and simple auth check the same configured users, so they count as one.
//
// It also refuses somebody whose access an admin revoked, whichever provider
// let them in; see userDisabled for the requests of a session they still have.
func checkLogin(storageBackend storage.Storage) func(*authsession.Identity) error {
	return func(identity *authsession.Identity) error {
		var known []string
		user, err := storageBackend.GetUser(identity.Subject)
		if err == nil && user.Disabled {
			return &authruntime.RefusedError{
				Reason: "Your access was revoked. Ask an admin.",
				Detail: fmt.Sprintf("the subject %q signed in through %q but an admin revoked their access", identity.Subject, identity.Provider),
			}
		}
		// MySQL and MariaDB compare text without regard to case, accents or
		// characters that do not print, so the row found may be somebody
		// else's. Signing in as them would hand over their devices.
		if err == nil && user.Subject != identity.Subject {
			return notTheSameSubject(identity, user.Subject)
		}
		switch {
		// a row an admin made for somebody who never signed in names no
		// provider; the devices have to say, as for no row at all
		case err == nil && user.Provider != "":
			known = append(known, user.Provider)
		case err == nil || errors.Is(err, storage.ErrUserNotFound):
			devices, err := storageBackend.List(identity.Subject)
			if err != nil {
				return fmt.Errorf("failed to read the devices of %q to check the sign-in: %w", identity.Subject, err)
			}
			for _, device := range devices {
				if device.Owner != identity.Subject {
					return notTheSameSubject(identity, device.Owner)
				}
				known = append(known, device.OwnerProvider)
			}
		default:
			return fmt.Errorf("failed to read the user %q to check the sign-in: %w", identity.Subject, err)
		}

		for _, provider := range known {
			// a device from before devices named their provider says
			// nothing either way
			if provider == "" || sameProvider(provider, identity.Provider) {
				continue
			}
			return &authruntime.RefusedError{
				Reason: "This account already signs in another way here. Sign in the way you did before, or ask an admin.",
				Detail: fmt.Sprintf("the subject %q signed in through %q belongs to a user of %q", identity.Subject, identity.Provider, provider),
			}
		}
		return nil
	}
}

// notTheSameSubject refuses a sign-in whose subject the database takes for
// one it already knows, although the two are not the same string.
func notTheSameSubject(identity *authsession.Identity, stored string) error {
	return &authruntime.RefusedError{
		Reason: "This account cannot be told apart from another one here. Ask an admin.",
		Detail: fmt.Sprintf("the subject %q signed in through %q is not the same as the stored %q, but the database compares them as equal", identity.Subject, identity.Provider, stored),
	}
}

// userDisabled says whether an admin revoked somebody's access. It is asked on
// every request, so that a session or an API token made before the revocation
// stops working with it.
func userDisabled(storageBackend storage.UserStorage) func(string) (bool, error) {
	return func(subject string) (bool, error) {
		user, err := storageBackend.GetUser(subject)
		switch {
		case err == nil:
			return user.Disabled, nil
		case errors.Is(err, storage.ErrUserNotFound):
			return false, nil
		default:
			return false, err
		}
	}
}

func sameProvider(a string, b string) bool {
	return a == b || (authconfig.HasPassword(a) && authconfig.HasPassword(b))
}

func newRouter(conf *config.AppConfig, deviceManager *devices.DeviceManager, storageBackend storage.Storage, wg wgembed.WireGuardInterface, browserSessions *websessions.Manager, look *branding.Branding) (http.Handler, error) {
	router := mux.NewRouter()
	// First of all, so that everything after it - the traces, the audit
	// trail, the sign-in log, the sessions somebody sees of their own -
	// reports the client rather than the proxy in front of this server.
	trustedProxies, err := web.ParseTrustedProxies(conf.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("failed to read trustedProxies: %w", err)
	}
	if trustedProxies.Any() {
		logrus.Infof("Trusting the X-Forwarded-For header of requests from %s: the address reported for a client is the one it connected to the proxy from", strings.Join(conf.TrustedProxies, ", "))
		router.Use(web.ClientAddrMiddleware(trustedProxies))
	}
	router.Use(web.TracesMiddleware)
	router.Use(web.RecoveryMiddleware)
	router.Use(web.SecurityHeadersMiddleware(conf.Auth.PictureOrigins()...))
	router.Use(audit.Middleware)
	// Passkeys are bound to the site the browser is on, which only the HTTP
	// request knows; the API handlers see it through the context.
	router.Use(users.Middleware)
	// Refuses a POST (or PUT, DELETE, ...) a browser sends on behalf of
	// another site: signing in or out, and the API. Scripts send no such
	// headers and are not affected.
	router.Use(http.NewCrossOriginProtection().Handler)

	// Health check endpoints; the more specific path has to come first
	router.Path("/health/live").Handler(web.LiveEndpoint(deviceManager))
	router.PathPrefix("/health").Handler(web.HealthEndpoint(deviceManager))

	// The configured colours and logo, for the sign-in pages as well
	look.RegisterRoutes(router)

	// Prometheus metrics endpoint (optionally basic-auth protected)
	router.Path("/metrics").Handler(metrics.Endpoint(&metrics.Deps{
		DeviceManager: deviceManager,
		Metadata:      conf.EnableMetadata,
		DeviceMetrics: conf.EnableDeviceMetrics,
		Metrics:       conf.Metrics,
	}))

	// Authentication middleware
	claims := authnz.ClaimsMiddleware(conf, userDisabled(storageBackend))
	// What a person can change about their own sign-in: their password, an
	// authenticator app, passkeys. All three need a built-in provider to
	// belong to - with an identity provider they are its business.
	//
	// The same objects serve the sign-in and the API, so that what one of
	// them turns on the other asks for, with nothing to keep in step.
	var passwords *users.Passwords
	var twoFactor *users.TwoFactor
	var passkeys *users.Passkeys
	if conf.Auth.ConfiguredEntries() > 0 {
		passwords = users.NewPasswords(storageBackend, conf.Auth.ConfiguredEntry, authconfig.PasswordMatches)
		passwords.UseSameEntry(authconfig.SameEntry)
		noteOwnAdminPassword(conf, storageBackend)
		// The issuer is what an authenticator app lists the account under.
		twoFactor = users.NewTwoFactor(storageBackend, passwords, twoFactorIssuer(conf))
		passkeys = users.NewPasskeys(storageBackend,
			users.RelyingPartyFromHost(conf.ExternalHost, !conf.HttpEnabled))
		twoFactor.UsePasskeys(passkeys)
	}

	options := []authnz.Option{
		authnz.WithLoginCheck(checkLogin(storageBackend)),
		authnz.WithLoginRecorder(recordLogin(storageBackend, deviceManager)),
		authnz.WithPasswords(storedPasswords{storage: storageBackend}),
	}
	if twoFactor != nil {
		options = append(options, authnz.WithTwoFactor(twoFactor), authnz.WithPasskeys(passkeys))
	}

	middleware, err := authnz.NewMiddleware(conf.Auth, claims, browserSessions, options...)
	if err != nil {
		return nil, fmt.Errorf("failed to set up authnz middleware: %w", err)
	}
	router.Use(middleware)

	// API tokens, after the session: a request that names a token acts as it
	// (and the middleware refuses every token while they are disabled)
	tokens := apitokens.New(storageBackend, claims, apitokens.WithMaxLifetime(conf.APITokenMaxLifetime))
	var acceptedTokens *apitokens.Manager
	if conf.EnableAPITokens {
		acceptedTokens = tokens
	}
	router.Use(apitokens.Middleware(acceptedTokens))

	// Subrouter for our site (web + api)
	site := router.PathPrefix("/").Subrouter()
	site.Use(authnz.RequireAuthentication)

	apiServices := &api.Services{
		Config:        conf,
		Branding:      look,
		DeviceManager: deviceManager,
		Tokens:        tokens,
		Sessions:      browserSessions,
		Claims:        claims,
		Passwords:     passwords,
		TwoFactor:     twoFactor,
		Passkeys:      passkeys,
		Wg:            wg,
	}

	// API
	site.PathPrefix("/api").Handler(http.StripPrefix("/api", api.Router(apiServices)))

	// Static website
	site.PathPrefix("/").Handler(web.Router())

	// around the router rather than in it: the router answers some requests
	// itself, before any of its middleware runs
	return limitRequestBodies(router), nil
}

// listenAndServe serves the web UI until a signal arrives or a listener fails.
// stopBackground runs before the servers are shut down.
func listenAndServe(conf *config.AppConfig, handler http.Handler, stopBackground func()) error {
	signalChan := make(chan os.Signal, 2)
	signal.Notify(signalChan, os.Interrupt, syscall.SIGTERM)
	errChan := make(chan error)

	// Listen
	var httpSrv *http.Server
	if conf.HttpEnabled {
		address := fmt.Sprintf("%s:%d", conf.HttpHost, conf.Port)

		httpSrv = newServer(address, handler)

		go func() {
			logrus.Infof("Web UI listening on http://%v", address)
			err := httpSrv.ListenAndServe()
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				errChan <- fmt.Errorf("unable to start http server: %w", err)
			}
		}()
	}

	var httpsSrv *http.Server
	if conf.HTTPS.Enabled {
		httpsAddress := fmt.Sprintf("%s:%d", conf.HTTPS.Host, conf.HTTPS.Port)

		certPath := conf.HTTPS.CertFile
		keyPath := conf.HTTPS.KeyFile
		if certPath == "" || keyPath == "" {
			certPath, keyPath = web.GetDefaultCertPaths()
		}

		tlsConfig, err := web.LoadTLSCert(certPath, keyPath, web.CertHosts(conf.ExternalHost))
		if err != nil {
			return fmt.Errorf("failed to load TLS certificate: %w", err)
		}

		httpsSrv = newServer(httpsAddress, handler)
		httpsSrv.TLSConfig = tlsConfig

		go func() {
			logrus.Infof("Web UI listening on https://%v", httpsAddress)
			err := httpsSrv.ListenAndServeTLS("", "") // Cert and key are already in TLSConfig
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				errChan <- fmt.Errorf("unable to start https server: %w", err)
			}
		}()
	}

	select {
	case <-signalChan:
		logrus.Info("shutting down server...")
		stopBackground()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if httpSrv != nil {
			if err := httpSrv.Shutdown(ctx); err != nil {
				logrus.Error(fmt.Errorf("unable to shutdown http server: %w", err))
			}
		}
		if httpsSrv != nil {
			if err := httpsSrv.Shutdown(ctx); err != nil {
				logrus.Error(fmt.Errorf("unable to shutdown https server: %w", err))
			}
		}
		return nil
	case err := <-errChan:
		return err
	}
}
