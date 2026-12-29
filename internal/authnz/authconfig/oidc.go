package authconfig

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/casbin/govaluate"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/gorilla/mux"
	"github.com/sirupsen/logrus"
	"golang.org/x/oauth2"

	"github.com/freifunkMUC/wg-access-server/internal/authnz/authruntime"
	"github.com/freifunkMUC/wg-access-server/internal/authnz/authsession"
	"github.com/freifunkMUC/wg-access-server/internal/authnz/authutil"
)

const OIDCAuthProvider = "oidc"

// OIDCConfig implements an OIDC client using the [Authorization Code Flow]
// [Authorization Code Flow]: https://openid.net/specs/openid-connect-core-1_0.html#CodeFlowAuth
type OIDCConfig struct {
	Name         string                    `yaml:"name"`
	Issuer       string                    `yaml:"issuer"`
	ClientID     string                    `yaml:"clientID"`
	ClientSecret string                    `yaml:"clientSecret"`
	Scopes       []string                  `yaml:"scopes"`
	RedirectURL  string                    `yaml:"redirectURL"`
	EmailDomains []string                  `yaml:"emailDomains"`
	ClaimMapping map[string]ruleExpression `yaml:"claimMapping"`
	// PolicyMapping decides which access policies somebody is in: one rule
	// per policy, over the same claims as ClaimMapping. Every rule that comes
	// out true puts them in its policy, so they can be in several. The
	// networks of a policy are configured under vpn.policies.
	PolicyMapping     map[string]ruleExpression `yaml:"policyMapping"`
	ClaimsFromIDToken bool                      `yaml:"claimsFromIDToken"`
	AccessClaim       string                    `yaml:"accessClaim"`
	// PictureOrigins are the origins the browser may load profile pictures
	// from, as named by the 'picture' claim. Empty: no pictures, initials only.
	PictureOrigins []string `yaml:"pictureOrigins"`
}

// DefaultOIDCName is what the users of 'auth.oidc' carry as their provider
// when it was given no name. Under 'auth.multiple' the key is the default.
const DefaultOIDCName = "OIDC"

// name is never empty: an empty provider name is what a device from before
// devices named their provider carries, and says nothing about anybody.
func (c *OIDCConfig) name() string {
	if c.Name == "" {
		return DefaultOIDCName
	}
	return c.Name
}

func (c *OIDCConfig) Provider() *authruntime.Provider {
	c.Scopes = ensureScopes(c.Scopes, c.EmailDomains)

	redirectURL, err := url.Parse(c.RedirectURL)
	if err != nil {
		panic(fmt.Errorf("redirect URL is not valid: %s: %w", c.RedirectURL, err))
	}

	// Discovery is tried right away, so that a mistake shows in the log at
	// start-up. A provider that is down must not keep the VPN from starting:
	// the next sign-in asks again.
	discovery := &oidcDiscovery{config: c}
	if _, err := discovery.connect(); err != nil {
		logrus.Errorf("OIDC provider %q: %v; trying again at the next sign-in", c.name(), err)
	}

	return &authruntime.Provider{
		Type: OIDCAuthProvider,
		Name: c.name(),
		Invoke: func(w http.ResponseWriter, r *http.Request, runtime *authruntime.ProviderRuntime) {
			connection, err := discovery.connect()
			if err != nil {
				providerUnavailable(w, err)
				return
			}
			c.loginHandler(runtime, connection.oauthConfig, connection.pkce)(w, r)
		},
		RegisterRoutes: func(router *mux.Router, runtime *authruntime.ProviderRuntime) error {
			router.HandleFunc(redirectURL.Path, func(w http.ResponseWriter, r *http.Request) {
				connection, err := discovery.connect()
				if err != nil {
					providerUnavailable(w, err)
					return
				}
				c.callbackHandler(runtime, connection.oauthConfig, connection.provider, connection.verifier)(w, r)
			})
			return nil
		},
	}
}

var (
	// discoveryTimeout bounds one request to the identity provider.
	discoveryTimeout = 10 * time.Second
	// discoveryRetryAfter is how long a failed discovery is remembered, so
	// that sign-in requests do not queue up behind a provider that is down.
	discoveryRetryAfter = 5 * time.Second
)

// oidcConnection is what the discovery document of a provider gives.
type oidcConnection struct {
	provider    *oidc.Provider
	verifier    *oidc.IDTokenVerifier
	oauthConfig *oauth2.Config
	pkce        bool
}

// oidcDiscovery asks the provider until it has answered once.
type oidcDiscovery struct {
	config *OIDCConfig

	mu         sync.Mutex
	connection *oidcConnection
	err        error
	failedAt   time.Time
}

func (d *oidcDiscovery) connect() (*oidcConnection, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.connection != nil {
		return d.connection, nil
	}
	if d.err != nil && time.Since(d.failedAt) < discoveryRetryAfter {
		return nil, d.err
	}

	// The context for the oidc.Provider must be long-lived for verifying ID tokens later-on
	ctx := oidc.ClientContext(context.Background(), &http.Client{Timeout: discoveryTimeout})
	provider, err := oidc.NewProvider(ctx, d.config.Issuer)
	if err != nil {
		d.err, d.failedAt = fmt.Errorf("failed to create OIDC provider: %w", err), time.Now()
		return nil, d.err
	}

	d.connection = &oidcConnection{
		provider: provider,
		verifier: provider.Verifier(&oidc.Config{ClientID: d.config.ClientID}),
		oauthConfig: &oauth2.Config{
			RedirectURL:  d.config.RedirectURL,
			ClientID:     d.config.ClientID,
			ClientSecret: d.config.ClientSecret,
			Scopes:       d.config.Scopes,
			Endpoint:     provider.Endpoint(),
		},
		pkce: supportsPKCE(provider),
	}
	d.err = nil
	return d.connection, nil
}

// providerUnavailable answers a sign-in while the discovery fails.
func providerUnavailable(w http.ResponseWriter, err error) {
	logrus.Warn(fmt.Errorf("OIDC sign-in not possible: %w", err))
	http.Error(w, "The identity provider cannot be reached, try again in a moment", http.StatusServiceUnavailable)
}

// supportsPKCE says whether the provider takes a PKCE code challenge. It is
// only sent to one that says so, so that a provider without PKCE keeps
// working.
func supportsPKCE(provider *oidc.Provider) bool {
	var metadata struct {
		CodeChallengeMethods []string `json:"code_challenge_methods_supported"`
	}
	if err := provider.Claims(&metadata); err != nil {
		return false
	}
	for _, method := range metadata.CodeChallengeMethods {
		if method == "S256" {
			return true
		}
	}
	return false
}

func (c *OIDCConfig) loginHandler(runtime *authruntime.ProviderRuntime, oauthConfig *oauth2.Config, pkce bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// 1. Client prepares an Authentication Request containing the desired request parameters.
		oauthStateString := authutil.RandomString(32)
		oidcNonce := authutil.RandomString(32)
		session := &authsession.AuthSession{
			State: &oauthStateString,
			Nonce: &oidcNonce,
		}
		options := []oauth2.AuthCodeOption{oidc.Nonce(oidcNonce)}
		// PKCE binds the code to this browser: a code that leaks - into the
		// logs of a proxy, or the browser history - cannot be redeemed by
		// anybody else. The nonce does not do that when the claims come from
		// the UserInfo endpoint, where no ID token is checked.
		if pkce {
			verifier := oauth2.GenerateVerifier()
			session.Verifier = &verifier
			options = append(options, oauth2.S256ChallengeOption(verifier))
		}
		err := runtime.SetSession(w, r, session)
		if err != nil {
			http.Error(w, "No session", http.StatusUnauthorized)
			return
		}
		// 2. Client sends the request to the Authorization Server.
		authCodeURL := oauthConfig.AuthCodeURL(oauthStateString, options...)
		http.Redirect(w, r, authCodeURL, http.StatusTemporaryRedirect)
	}
}

// signInFailed answers a sign-in the identity provider did not complete. What
// went wrong goes to the log; the browser is not told the details.
func signInFailed(w http.ResponseWriter, err error) {
	logrus.Warn(fmt.Errorf("OIDC sign-in failed: %w", err))
	http.Error(w, "The sign-in with the identity provider failed", http.StatusBadGateway)
}

func (c *OIDCConfig) callbackHandler(runtime *authruntime.ProviderRuntime, oauthConfig *oauth2.Config,
	provider *oidc.Provider, verifier *oidc.IDTokenVerifier) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		// 3. Authorization Server Authenticates the End-User.
		// 4. Authorization Server obtains End-User Consent/Authorization.
		// 5. Authorization Server sends the End-User back to the Client with an Authorization Code.

		s, err := runtime.GetSession(r)
		if err != nil {
			http.Error(w, "No session", http.StatusBadRequest)
			return
		}

		// Make sure the returned state matches the one saved in the session cookie to prevent CSRF attacks
		state := r.FormValue("state")
		if s.State == nil {
			http.Error(w, "No state associated with session", http.StatusBadRequest)
			return
		} else if *s.State != state {
			http.Error(w, "Bad state value", http.StatusBadRequest)
			return
		}

		// The provider sends an error instead of a code when the sign-in
		// was not completed there - somebody pressed "cancel", or may not
		// use this application. There is nothing to exchange then.
		if reason := r.FormValue("error"); reason != "" {
			logrus.Infof("OIDC sign-in was not completed: %s", reason)
			http.Error(w, "The sign-in with the identity provider was not completed", http.StatusForbidden)
			return
		}

		authCode := r.FormValue("code")

		// The calls to the provider below get the timeout the discovery
		// has. Without one a provider that accepts the connection and then
		// says nothing holds the sign-in, and a connection, until the
		// browser gives up.
		ctx := oidc.ClientContext(r.Context(), &http.Client{Timeout: discoveryTimeout})

		// 6. Client requests a response using the Authorization Code at the Token Endpoint.
		// 7. Client receives a response that contains an ID Token and Access Token in the response body.
		var exchangeOptions []oauth2.AuthCodeOption
		if s.Verifier != nil {
			exchangeOptions = append(exchangeOptions, oauth2.VerifierOption(*s.Verifier))
		}
		oauth2Token, err := oauthConfig.Exchange(ctx, authCode, exchangeOptions...)
		if err != nil {
			signInFailed(w, fmt.Errorf("unable to exchange tokens: %w", err))
			return
		}

		// 8. Client validates the ID token and retrieves the End-User's Subject Identifier.
		oidcClaims := make(map[string]interface{})
		if !c.ClaimsFromIDToken {
			// Use the UserInfo endpoint to retrieve the claims
			logrus.Debug("Retrieving claims from UserInfo endpoint")
			info, err := provider.UserInfo(ctx, oauthConfig.TokenSource(ctx, oauth2Token))
			if err != nil {
				signInFailed(w, fmt.Errorf("unable to get UserInfo: %w", err))
				return
			}

			// Dump the claims
			err = info.Claims(&oidcClaims)
			if err != nil {
				signInFailed(w, fmt.Errorf("unable to unmarshal claims from UserInfo JSON: %w", err))
				return
			}
			// The claim the identity is built from below, not info.Subject:
			// a struct field also takes a key spelled "Sub".
			userInfoSubject, _ := oidcClaims["sub"].(string)
			if err := checkIDTokenSubject(oauth2Token, userInfoSubject); err != nil {
				signInFailed(w, err)
				return
			}
			// No ID token is verified here, but the one that came with the
			// code still says which sign-in the code belongs to.
			if err := checkIDTokenNonce(oauth2Token, s.Nonce); err != nil {
				signInFailed(w, err)
				return
			}
		} else {
			// Extract and parse the ID token to retrieve the claims
			logrus.Debug("Retrieving claims from ID Token")
			rawIDToken, ok := oauth2Token.Extra("id_token").(string)
			if !ok {
				signInFailed(w, errors.New("no id_token field in OAuth2 token"))
				return
			}
			// Parse and verify ID Token payload
			idToken, err := verifier.Verify(ctx, rawIDToken)
			if err != nil {
				signInFailed(w, fmt.Errorf("failed to verify ID token: %w", err))
				return
			}

			// Verify the nonce in the ID token matches the one stored in the session
			// to prevent replay attacks
			if s.Nonce == nil {
				http.Error(w, "No nonce associated with session", http.StatusBadRequest)
				return
			} else if idToken.Nonce != *s.Nonce {
				http.Error(w, "Bad nonce value in ID token", http.StatusBadRequest)
				return
			}

			// Dump the claims
			err = idToken.Claims(&oidcClaims)
			if err != nil {
				signInFailed(w, fmt.Errorf("unable to unmarshal claims from ID token JSON: %w", err))
				return
			}
		}

		email, _ := oidcClaims["email"].(string)
		if len(c.EmailDomains) > 0 {
			verified, stated := emailVerified(oidcClaims)
			if stated && !verified {
				logrus.Warnf("Refusing login of '%s': the identity provider reports the email address as unverified", email)
				http.Error(w, "Email address is not verified", http.StatusForbidden)
				return
			}
			if !stated {
				// Worth saying out loud: the domain restriction is then only
				// as good as whatever the provider does about verification.
				logrus.Warnf("The identity provider did not state whether the email address of '%s' is verified", email)
			}
		}
		if msg, valid := verifyEmailDomain(c.EmailDomains, email); !valid {
			http.Error(w, msg, http.StatusForbidden)
			return
		}

		claims, err := evaluateClaimMapping(c.ClaimMapping, oidcClaims)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		if err := evaluatePolicyMapping(claims, c.PolicyMapping, oidcClaims); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		// Build the authnz Identity for the user, they are now considered logged in
		subject, _ := oidcClaims["sub"].(string)
		if subject == "" {
			signInFailed(w, errors.New("no 'sub' claim returned from authorization provider"))
			return
		}
		identity := &authsession.Identity{
			Provider: c.name(),
			Subject:  subject,
			Claims:   *claims,
			Picture:  pictureURL(oidcClaims, c.PictureOrigins),
		}
		identity.Name = displayName(oidcClaims)
		if email != "" {
			identity.Email = email
		}

		err = runtime.SetSession(w, r, &authsession.AuthSession{
			Identity: identity,
		})
		if err != nil {
			sessionNotStarted(w, r, err, "after the OIDC sign-in")
			return
		}

		runtime.Done(w, r)
	}
}

// checkIDTokenSubject holds the UserInfo response against the ID token, when
// there is one (OpenID Connect Core 5.3.2). The token came straight from the
// token endpoint, so only its payload is read and not the signature, which
// keeps providers working whose signature cannot be verified here (HS256).
func checkIDTokenSubject(token *oauth2.Token, subject string) error {
	claims, err := unverifiedIDTokenClaims(token)
	if err != nil || claims == nil {
		return err
	}
	if tokenSubject, _ := claims["sub"].(string); tokenSubject != subject {
		return errors.New("the UserInfo response and the ID token name different subjects")
	}
	return nil
}

// checkIDTokenNonce refuses a code that was issued for another sign-in than
// the one this browser started: its ID token carries the nonce of that other
// sign-in. Without it, and without PKCE, a code that leaked could be redeemed
// from anybody's browser when the claims come from the UserInfo endpoint.
//
// A token without a nonce is let through: a provider that leaves it out
// worked before, and its users must not be locked out by an update.
func checkIDTokenNonce(token *oauth2.Token, nonce *string) error {
	claims, err := unverifiedIDTokenClaims(token)
	if err != nil || claims == nil {
		return err
	}
	tokenNonce, stated := claims["nonce"]
	if !stated {
		logrus.Warn("The identity provider sent an ID token without a nonce: the sign-in could not be checked against it")
		return nil
	}
	if given, _ := tokenNonce.(string); nonce == nil || given != *nonce {
		return errors.New("the ID token carries the nonce of another sign-in")
	}
	return nil
}

// unverifiedIDTokenClaims returns the payload of the ID token that came with
// the code, or nil when there is none to read: no token, or an encrypted one.
func unverifiedIDTokenClaims(token *oauth2.Token) (map[string]interface{}, error) {
	raw, _ := token.Extra("id_token").(string)
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("unable to decode the ID token: %w", err)
	}
	// A map, so that only the exact key counts: a struct field would also
	// take "Sub" or "SUB", whichever comes last.
	claims := map[string]interface{}{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("unable to read the ID token: %w", err)
	}
	return claims, nil
}

// nameClaims are the claims somebody's display name is taken from, best
// first. Not every provider fills 'name': Keycloak only does once a user has
// a first and a last name, and an installation whose users have neither had
// the whole UI call them by their subject. The username they know themselves
// by is a far better label than that.
var nameClaims = []string{"name", "preferred_username", "nickname", "given_name"}

// displayName returns what to call the person these claims describe, empty
// when the provider sent nothing to call them by.
func displayName(claims map[string]interface{}) string {
	for _, claim := range nameClaims {
		if name, ok := claims[claim].(string); ok && strings.TrimSpace(name) != "" {
			return strings.TrimSpace(name)
		}
	}
	return ""
}

// ensureScopes returns the scopes to request from the provider. Restricting
// access by email domain needs the email claim, and a provider only sends it
// when the email scope was asked for - without it every single login would be
// refused for not having an address.
func ensureScopes(configured []string, emailDomains []string) []string {
	scopes := configured
	if len(scopes) == 0 {
		// 'profile' comes along by default: without it a provider sends
		// neither a name nor a username, and everybody ends up listed by
		// their subject - the opaque identifier their provider issues.
		scopes = []string{oidc.ScopeOpenID, "profile"}
	} else if !slices.Contains(scopes, "profile") {
		logrus.Warn("The configured OIDC scopes do not include 'profile': " +
			"users and their devices will be listed by their subject, not by their name")
	}
	if len(emailDomains) == 0 || slices.Contains(scopes, "email") {
		return scopes
	}

	logrus.Warnf("Adding the 'email' scope: emailDomains is configured, which needs the email claim")
	return append(slices.Clone(scopes), "email")
}

// emailVerified reports whether the provider marked the address as verified,
// and whether it said anything about it at all. Providers send either a bool
// or a string.
func emailVerified(claims map[string]interface{}) (verified bool, stated bool) {
	switch value := claims["email_verified"].(type) {
	case bool:
		return value, true
	case string:
		return strings.EqualFold(value, "true"), true
	}
	return false, false
}

func verifyEmailDomain(allowedDomains []string, email string) (string, bool) {
	if len(allowedDomains) == 0 {
		return "", true
	}

	parsed := strings.Split(email, "@")

	// check we have 2 parts i.e. <user>@<domain>
	if len(parsed) != 2 {
		return "Missing or invalid email address", false
	}

	// match the domain against the list of allowed domains. Domain names are
	// not case sensitive, and providers do hand out addresses as the user
	// typed them.
	for _, domain := range allowedDomains {
		if strings.EqualFold(domain, parsed[1]) {
			return "", true
		}
	}

	return "Email domain not authorized", false
}

// evaluateClaimMapping translates OIDC claims to custom authnz claims.
func evaluateClaimMapping(claimMapping map[string]ruleExpression, oidcClaims map[string]interface{}) (*authsession.Claims, error) {
	claims := &authsession.Claims{}
	for claimName, rule := range claimMapping {
		if missing, ok := missingClaim(rule, oidcClaims); ok {
			logrus.Warnf("The rule of claim '%s' names the claim '%s', which the identity provider did not send: the rule does not apply to this sign-in", claimName, missing)
			continue
		}
		result, err := rule.Evaluate(oidcClaims)
		if err != nil {
			return nil, err
		}

		// If result is 'false' or an empty string then don't include the Claim
		if val, ok := result.(bool); ok && val {
			claims.Add(claimName, strconv.FormatBool(val))
		} else if val, ok := result.(string); ok && len(val) > 0 {
			claims.Add(claimName, val)
		}
	}
	return claims, nil
}

// evaluatePolicyMapping adds a claim for every policy whose rule holds. The
// names are gone through in order, so the policies of a user do not depend on
// how Go happened to walk a map.
func evaluatePolicyMapping(claims *authsession.Claims, policyMapping map[string]ruleExpression, oidcClaims map[string]interface{}) error {
	names := make([]string, 0, len(policyMapping))
	for name := range policyMapping {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		if missing, ok := missingClaim(policyMapping[name], oidcClaims); ok {
			logrus.Warnf("The rule of policy '%s' names the claim '%s', which the identity provider did not send: the rule does not apply to this sign-in", name, missing)
			continue
		}
		result, err := policyMapping[name].Evaluate(oidcClaims)
		if err != nil {
			return fmt.Errorf("failed to evaluate the rule of policy '%s': %w", name, err)
		}
		// Only a rule that says yes. A policy name is what the configuration
		// calls it, never something the rule returns - that would let a claim
		// of the provider name a policy.
		if applies, ok := result.(bool); ok && applies {
			claims.Add(authsession.PolicyClaim, name)
		}
	}
	return nil
}

// missingClaim returns a claim the rule names and the provider did not send.
// Providers leave out what is empty - somebody in no group has no 'groups' -
// and such a rule cannot be worked out. It is then taken as not matched,
// whatever it says: putting an empty list in place of the claim would turn a
// negated rule into a yes, and hand out what the rule guards.
func missingClaim(rule ruleExpression, oidcClaims map[string]interface{}) (string, bool) {
	if rule.EvaluableExpression == nil {
		return "", false
	}
	for _, name := range rule.Vars() {
		if _, sent := oidcClaims[name]; !sent {
			return name, true
		}
	}
	return "", false
}

type ruleExpression struct {
	*govaluate.EvaluableExpression
}

// MarshalYAML writes the rule back as the expression it was read from.
func (r ruleExpression) MarshalYAML() (interface{}, error) {
	return r.String(), nil
}

// UnmarshalYAML will decode a RuleExpression/govalidate into yaml string
func (r *ruleExpression) UnmarshalYAML(unmarshal func(interface{}) error) error {
	var ruleStr string
	if err := unmarshal(&ruleStr); err != nil {
		return err
	}
	parsedRule, err := govaluate.NewEvaluableExpression(ruleStr)
	if err != nil {
		return fmt.Errorf("unable to process OIDC rule: %w", err)
	}
	ruleExpression := &ruleExpression{parsedRule}
	*r = *ruleExpression
	return nil
}
