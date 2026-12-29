package authconfig

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/gorilla/mux"
	"github.com/sirupsen/logrus"
	"golang.org/x/oauth2"

	"github.com/freifunkMUC/wg-access-server/internal/authnz/authruntime"
	"github.com/freifunkMUC/wg-access-server/internal/authnz/authsession"
	"github.com/freifunkMUC/wg-access-server/internal/authnz/authutil"
)

const GithubAuthProvider = "github"

// GithubConfig signs users in with their GitHub account. GitHub offers
// OAuth2 but no OpenID Connect for this, so it is a provider of its own
// rather than an OIDC configuration.
//
// Anybody can create a GitHub account, so who may sign in has to be
// restricted: by organization, by team or by user.
type GithubConfig struct {
	// Name is shown on the sign-in button. Defaults to "GitHub".
	Name         string `yaml:"name"`
	ClientID     string `yaml:"clientID"`
	ClientSecret string `yaml:"clientSecret"`
	RedirectURL  string `yaml:"redirectURL"`
	// BaseURL of a GitHub Enterprise Server, e.g. https://github.example.com.
	// Empty for github.com.
	BaseURL string `yaml:"baseURL"`

	// Members of any of these organizations may sign in.
	Organizations []string `yaml:"organizations"`
	// Members of any of these teams may sign in, as "organization/team-slug".
	Teams []string `yaml:"teams"`
	// These GitHub users may sign in, as "login:id". Only the id is
	// matched: a login can be changed, and the old one registered by
	// somebody else. The login is there for whoever reads the configuration.
	Users []string `yaml:"users"`

	// Members of these teams are admins, as "organization/team-slug".
	AdminTeams []string `yaml:"adminTeams"`
	// These GitHub users are admins, as "login:id" like Users.
	AdminUsers []string `yaml:"adminUsers"`
}

// githubUser is an entry of Users or AdminUsers.
type githubUser struct {
	login string
	id    int64
}

// parseGithubUser reads a "login:id" entry.
func parseGithubUser(entry string) (githubUser, error) {
	login, id, ok := strings.Cut(entry, ":")
	parsed, err := strconv.ParseInt(id, 10, 64)
	if !ok || login == "" || err != nil || parsed <= 0 {
		return githubUser{}, fmt.Errorf("user %q is not of the form login:id - a login alone can be registered by somebody else once it is free", entry)
	}
	return githubUser{login: login, id: parsed}, nil
}

// findGithubUser returns the entry of list with the given id. Entries that
// cannot be read match nobody; Validate refuses them at startup.
func findGithubUser(list []string, id int64) (githubUser, bool) {
	for _, entry := range list {
		if user, err := parseGithubUser(entry); err == nil && user.id == id {
			return user, true
		}
	}
	return githubUser{}, false
}

// Validate reports a configuration that would not work, or that would let
// every GitHub user in.
func (c *GithubConfig) Validate() error {
	if c.ClientID == "" || c.ClientSecret == "" || c.RedirectURL == "" {
		return errors.New("clientID, clientSecret and redirectURL are required")
	}
	if _, err := url.Parse(c.RedirectURL); err != nil {
		return fmt.Errorf("redirectURL is not a URL: %s: %w", c.RedirectURL, err)
	}
	if c.BaseURL != "" {
		if u, err := url.Parse(c.BaseURL); err != nil || u.Scheme == "" || u.Host == "" {
			return fmt.Errorf("baseURL is not a URL such as https://github.example.com: %s", c.BaseURL)
		}
	}
	if len(c.Organizations) == 0 && len(c.Teams) == 0 && len(c.Users) == 0 {
		return errors.New("anybody can create a GitHub account - restrict who may sign in with organizations, teams or users")
	}
	for _, entry := range slices.Concat(c.Users, c.AdminUsers) {
		if _, err := parseGithubUser(entry); err != nil {
			return fmt.Errorf("%w (the id of a login is at %s/users/<login>)", err, c.apiURL())
		}
	}
	for _, team := range slices.Concat(c.Teams, c.AdminTeams) {
		if org, slug, ok := strings.Cut(team, "/"); !ok || org == "" || slug == "" || strings.Contains(slug, "/") {
			return fmt.Errorf("team %q is not of the form organization/team-slug", team)
		}
	}
	return nil
}

func (c *GithubConfig) name() string {
	if c.Name == "" {
		return "GitHub"
	}
	return c.Name
}

// endpoints returns where to send the user to sign in, where to exchange the
// code for a token, and where the REST API is.
func (c *GithubConfig) endpoints() (oauth2.Endpoint, string) {
	if c.BaseURL == "" {
		return oauth2.Endpoint{
			AuthURL:  "https://github.com/login/oauth/authorize",
			TokenURL: "https://github.com/login/oauth/access_token",
		}, "https://api.github.com"
	}
	base := strings.TrimSuffix(c.BaseURL, "/")
	return oauth2.Endpoint{
		AuthURL:  base + "/login/oauth/authorize",
		TokenURL: base + "/login/oauth/access_token",
	}, base + "/api/v3"
}

// apiURL is where the REST API is.
func (c *GithubConfig) apiURL() string {
	_, api := c.endpoints()
	return api
}

// scopes asks for no more than the configuration needs: the email address
// is only shown, and organization and team membership can only be read with
// read:org.
func (c *GithubConfig) scopes() []string {
	scopes := []string{"user:email"}
	if len(c.Organizations) > 0 || len(c.Teams) > 0 || len(c.AdminTeams) > 0 {
		scopes = append(scopes, "read:org")
	}
	return scopes
}

// subject identifies a GitHub user. It is the numeric id rather than the
// login: a login can be changed, and the old one registered by somebody else.
// The prefix keeps it apart from the subjects of other providers - GitLab's
// are numeric ids, too.
func (c *GithubConfig) subject(id int64) string {
	if c.BaseURL == "" {
		return "github:" + strconv.FormatInt(id, 10)
	}
	host := c.BaseURL
	if u, err := url.Parse(c.BaseURL); err == nil {
		host = u.Host
	}
	return "github@" + host + ":" + strconv.FormatInt(id, 10)
}

func (c *GithubConfig) Provider() *authruntime.Provider {
	// ReadConfig has already refused to start with an invalid configuration;
	// this only guards callers that skipped it.
	if err := c.Validate(); err != nil {
		panic(fmt.Errorf("invalid GitHub configuration: %w", err))
	}

	endpoint, apiURL := c.endpoints()
	oauthConfig := &oauth2.Config{
		ClientID:     c.ClientID,
		ClientSecret: c.ClientSecret,
		RedirectURL:  c.RedirectURL,
		Scopes:       c.scopes(),
		Endpoint:     endpoint,
	}
	redirectURL, _ := url.Parse(c.RedirectURL)

	return &authruntime.Provider{
		Type: GithubAuthProvider,
		Name: c.name(),
		Invoke: func(w http.ResponseWriter, r *http.Request, runtime *authruntime.ProviderRuntime) {
			state := authutil.RandomString(32)
			// PKCE binds the code to this browser, as for an OIDC provider:
			// a code that leaks cannot be redeemed by anybody else. GitHub
			// has no discovery document to say so, and takes S256.
			verifier := oauth2.GenerateVerifier()
			if err := runtime.SetSession(w, r, &authsession.AuthSession{State: &state, Verifier: &verifier}); err != nil {
				http.Error(w, "No session", http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, oauthConfig.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier)), http.StatusTemporaryRedirect)
		},
		RegisterRoutes: func(router *mux.Router, runtime *authruntime.ProviderRuntime) error {
			router.HandleFunc(redirectURL.Path, c.callbackHandler(runtime, oauthConfig, apiURL))
			return nil
		},
		Branding: authruntime.ProviderBranding{
			Background: "#24292f",
			Color:      "white",
			Icon:       svgDataURL(githubIcon),
		},
	}
}

func (c *GithubConfig) callbackHandler(runtime *authruntime.ProviderRuntime, oauthConfig *oauth2.Config, apiURL string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, err := runtime.GetSession(r)
		if err != nil || s.State == nil {
			http.Error(w, "No sign-in in progress - please start again", http.StatusBadRequest)
			return
		}
		// the state ties the answer to the sign-in this browser started (CSRF)
		if r.FormValue("state") != *s.State {
			http.Error(w, "Bad state value", http.StatusBadRequest)
			return
		}
		if reason := r.FormValue("error"); reason != "" {
			logrus.Infof("GitHub sign-in was not completed: %s", reason)
			http.Error(w, "The sign-in with GitHub was not completed", http.StatusForbidden)
			return
		}

		var exchangeOptions []oauth2.AuthCodeOption
		if s.Verifier != nil {
			exchangeOptions = append(exchangeOptions, oauth2.VerifierOption(*s.Verifier))
		}
		token, err := oauthConfig.Exchange(r.Context(), r.FormValue("code"), exchangeOptions...)
		if err != nil {
			logrus.Error(fmt.Errorf("failed to exchange the GitHub authorization code: %w", err))
			http.Error(w, "The sign-in with GitHub failed", http.StatusBadGateway)
			return
		}
		api := &githubAPI{client: oauthConfig.Client(r.Context(), token), baseURL: apiURL}

		identity, err := c.identity(r.Context(), api)
		var refused *refusedError
		if errors.As(err, &refused) {
			logrus.Warnf("Refused the GitHub sign-in of '%s' (remote address: %s): %s", refused.login, r.RemoteAddr, refused.reason)
			http.Error(w, "Your GitHub account is not allowed to use this server.", http.StatusForbidden)
			return
		}
		if err != nil {
			logrus.Error(fmt.Errorf("failed to read the GitHub account: %w", err))
			http.Error(w, "The sign-in with GitHub failed", http.StatusBadGateway)
			return
		}

		if err := runtime.SetSession(w, r, &authsession.AuthSession{Identity: identity}); err != nil {
			sessionNotStarted(w, r, err, "after the GitHub sign-in")
			return
		}
		runtime.Done(w, r)
	}
}

type refusedError struct {
	login  string
	reason string
}

func (e *refusedError) Error() string {
	return e.reason
}

// identity reads the GitHub account and decides whether it may sign in.
func (c *GithubConfig) identity(ctx context.Context, api *githubAPI) (*authsession.Identity, error) {
	var user struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
		Name  string `json:"name"`
	}
	if err := api.get(ctx, "/user", &user); err != nil {
		return nil, err
	}
	if user.ID == 0 || user.Login == "" {
		return nil, errors.New("GitHub returned no user")
	}

	var teams []string
	if len(c.Teams) > 0 || len(c.AdminTeams) > 0 {
		var err error
		if teams, err = api.teams(ctx); err != nil {
			return nil, err
		}
	}

	allowed, err := c.allowed(ctx, api, user.ID, user.Login, teams)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, &refusedError{user.Login, "not in any of the configured organizations, teams or users"}
	}

	identity := &authsession.Identity{
		Provider: c.name(),
		Subject:  c.subject(user.ID),
		Name:     user.Name,
		Email:    api.primaryEmail(ctx),
	}
	if identity.Name == "" {
		identity.Name = user.Login
	}
	if c.listed(c.AdminUsers, "adminUsers", user.ID, user.Login) || intersectsFold(c.AdminTeams, teams) {
		identity.Claims.MakeAdmin()
	}
	return identity, nil
}

// listed reports whether the account with this id is in list, and warns when
// it is listed under a login it no longer has: the configuration is out of
// date, and the login in it may already belong to somebody else.
func (c *GithubConfig) listed(list []string, name string, id int64, login string) bool {
	user, ok := findGithubUser(list, id)
	if ok && !strings.EqualFold(user.login, login) {
		logrus.Warnf("The GitHub user %d is in %s as %q but is called %q now: update the configuration", id, name, user.login, login)
	}
	return ok
}

func (c *GithubConfig) allowed(ctx context.Context, api *githubAPI, id int64, login string, teams []string) (bool, error) {
	if c.listed(c.Users, "users", id, login) || intersectsFold(c.Teams, teams) {
		return true, nil
	}
	// An organization that answers 403 - it blocks this OAuth app, or asks
	// for a single sign-on the token does not have - says nothing about the
	// others, so they are still asked. It is no "yes" either: when none of
	// them confirms the membership, the failure is what is reported.
	var forbidden error
	for _, org := range c.Organizations {
		member, err := api.isMember(ctx, org)
		if errors.Is(err, errForbidden) {
			logrus.Warnf("GitHub does not let this app ask about the organization %q, trying the others: %v", org, err)
			forbidden = err
			continue
		}
		if err != nil {
			return false, err
		}
		if member {
			return true, nil
		}
	}
	return false, forbidden
}

// githubAPI calls the REST API on behalf of the signed in user.
type githubAPI struct {
	client  *http.Client
	baseURL string
}

// errNotFound is GitHub's answer for a membership that does not exist.
var errNotFound = errors.New("not found")

// errForbidden is GitHub's answer for something this app may not ask.
var errForbidden = errors.New("forbidden")

func (a *githubAPI) get(ctx context.Context, path string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.baseURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

	res, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	defer func() { _ = res.Body.Close() }()

	if res.StatusCode == http.StatusNotFound {
		return errNotFound
	}
	if res.StatusCode == http.StatusForbidden {
		return fmt.Errorf("GET %s: %s: %w", path, res.Status, errForbidden)
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", path, res.Status)
	}
	if err := json.NewDecoder(res.Body).Decode(into); err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	return nil
}

// isMember reports whether the user is an active member of org. GitHub
// answers 404 for "no", and also for an organization that does not let this
// OAuth app see its members - which cannot be told apart from here.
func (a *githubAPI) isMember(ctx context.Context, org string) (bool, error) {
	var membership struct {
		State string `json:"state"`
	}
	err := a.get(ctx, "/user/memberships/orgs/"+url.PathEscape(org), &membership)
	if errors.Is(err, errNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return membership.State == "active", nil
}

// teams returns the user's teams as "organization/team-slug".
func (a *githubAPI) teams(ctx context.Context) ([]string, error) {
	const perPage = 100
	var all []string
	// ten pages are a thousand teams, which nobody signing in to a VPN has
	for page := 1; page <= 10; page++ {
		var teams []struct {
			Slug         string `json:"slug"`
			Organization struct {
				Login string `json:"login"`
			} `json:"organization"`
		}
		if err := a.get(ctx, fmt.Sprintf("/user/teams?per_page=%d&page=%d", perPage, page), &teams); err != nil {
			return nil, err
		}
		for _, t := range teams {
			all = append(all, t.Organization.Login+"/"+t.Slug)
		}
		if len(teams) < perPage {
			break
		}
	}
	return all, nil
}

// primaryEmail returns the user's primary address if GitHub verified it. It
// is only shown in the web UI, so failing to read it is no reason to refuse
// the sign-in.
func (a *githubAPI) primaryEmail(ctx context.Context) string {
	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := a.get(ctx, "/user/emails", &emails); err != nil {
		logrus.Debug(fmt.Errorf("failed to read the GitHub email addresses: %w", err))
		return ""
	}
	for _, e := range emails {
		if e.Primary && e.Verified {
			return e.Email
		}
	}
	return ""
}

// GitHub logins, organizations and team slugs are case insensitive.
func containsFold(list []string, value string) bool {
	return slices.ContainsFunc(list, func(item string) bool { return strings.EqualFold(item, value) })
}

func intersectsFold(configured []string, actual []string) bool {
	return slices.ContainsFunc(actual, func(item string) bool { return containsFold(configured, item) })
}
