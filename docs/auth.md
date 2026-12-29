# Authentication

wg-access-server supports local user lists, OpenID Connect, GitLab and GitHub
authentication. Configure the providers in `config.yaml`. To create the built-in
administrator account, set `adminPassword`; otherwise, configure an authentication
provider that grants administrator access.

The following authentication backends are currently supported:

| Backend        | Use Case                                                                                      | Notes                                                               |
| -------------- | --------------------------------------------------------------------------------------------- | ------------------------------------------------------------------- |
| Simple Auth    | Deployments with a static list of users                                                     | Fallback for the built-in admin account when no auth backend is configured |
| Basic Auth     | Like Simple Auth, but using HTTP Basic Auth for login                                         | Logout does not work because browsers caches Basic Auth credentials |
| OpenID Connect | For delegating authentication to an existing identity solution                                |                                                                     |
| GitLab         | For delegating authentication to GitLab. Supports self-hosted GitLab.                       |                                                                     |
| GitHub         | Signing in with a GitHub account, restricted to organizations, teams or users. Supports GitHub Enterprise Server. | Needs an OAuth app, see [GitHub](#github) |

If `adminPassword` is set, an administrator account will be added with the username of `adminUsername` (default `admin`)
to the Simple Auth or Basic Auth backend; whichever is enabled, automatically enabling Simple if both are unset,
preferring Simple to Basic if both are enabled.

## Configuration

Currently authentication providers are only configurable via the wg-access-server
config file (config.yaml).

Below is an annotated example config section that can be used as a starting point.

```yaml
# You can disable the builtin admin account by leaving out 'adminPassword'. Requires another backend to be configured.
adminPassword: "<admin password>"
# adminUsername sets the user for the Basic/Simple Auth admin account if adminPassword is set.
# Every user of the basic and simple backend with a username matching adminUsername will have admin privileges.
adminUsername: "admin"
# Configure zero or more authentication backends
auth:
  sessionStore:
    # 32 random bytes in hexadecimal encoding (64 chars) used to sign session cookies. It's generated randomly
    # if not present. Need to be set when running in HA setup (more than one replica)
    secret: "<session store secret>"
    # How long a web session stays valid, as a duration such as "24h".
    # Defaults to 720h (30 days). Sessions are kept in the server's storage,
    # but the identity of a session - its claims, such as whether the user is
    # an admin or has the `accessClaim` - is the one from sign-in and is not
    # asked of the identity provider again. A session ends when its user is
    # deleted or has their access revoked in the web UI, when they sign out,
    # and when this time has passed. This value is therefore also how long it
    # takes for access revoked or reduced at the provider to take effect, so
    # shorten it if that matters to you. See "How long access outlasts a
    # removal" below.
    maxAge: "720h"
    # Mark the session cookie as Secure so browsers only send it over HTTPS.
    # Defaults to false, because the web UI is also served over plain HTTP on
    # `port` - enabling this while users reach the UI over http:// silently
    # breaks login. Turn it on when the UI is only reachable via HTTPS, also
    # behind a proxy that terminates TLS. WG_SESSION_COOKIE_SECURE=true or
    # --session-cookie-secure does the same.
    secure: false
  simple:
    # Users is a list of htpasswd encoded username:password pairs
    # supports BCrypt, Sha, Ssha, Md5
    # You can create a user using "htpasswd -nB <username>"
    users: []
  # HTTP Basic Authentication
  basic:
    # Users is a list of htpasswd encoded username:password pairs
    # supports BCrypt, Sha, Ssha, Md5
    # You can create a user using "htpasswd -nB <username>"
    users: []
  oidc:
    # A name for the backend (is shown on the login page and possibly in the devices list of the 'all devices' admin page)
    # Every identity provider needs a name of its own, and none may be called "basic" or "simple":
    # the name tells the users of different providers apart, so the server refuses to start otherwise.
    # Do not rename it once people have signed in: the name is remembered with them, and a sign-in
    # through a provider of another name is refused (see "One identifier, one provider").
    # Without a name the provider is called "OIDC" ("GitLab" for gitlab, the key under 'multiple').
    name: "My OIDC Backend"
    # Should point to the OIDC Issuer (excluding /.well-known/openid-configuration)
    issuer: "https://identity.example.com"
    # Your OIDC client credentials which would be provided by your OIDC provider
    clientID: "<client-id>"
    clientSecret: "<client-secret>"
    # The full redirect URL
    # The path can be almost anything as long as it doesn't
    # conflict with a path that the web UI uses.
    # /callback is recommended.
    redirectURL: "https://wg-access-server.example.com/callback"
    # List of scopes to request claims for. Must include 'openid'.
    # 'email' is added automatically when 'emailDomains' is used.
    # 'profile' is what makes the provider send a name or a username: without
    # it the UI lists everybody by their subject, the opaque identifier the
    # provider issues. The name is taken from the 'name' claim, falling back
    # to 'preferred_username', 'nickname' and 'given_name' - Keycloak only
    # fills 'name' for users who have a first and a last name.
    # Add custom ones if required for 'claimMapping'.
    # Defaults to ["openid", "profile"]
    scopes:
      - openid
      - profile
      - email
    # You can optionally restrict access to users with an email address
    # that matches an allowed domain. The comparison ignores case.
    # If empty or omitted then all email domains will be allowed.
    # Setting this adds the 'email' scope to the request if it is missing,
    # because the provider only sends the address when it was asked for.
    # A login is refused if the provider reports the address as unverified
    # ('email_verified: false'). Providers that say nothing about it are
    # accepted - the restriction is then only as good as whatever the
    # provider does about verification.
    emailDomains:
      - example.com
    # This is an advanced feature that allows you to define OIDC claim mapping expressions.
    # This feature is used to define wg-access-server admins based off a claim in your OIDC token.
    # A JSON-like object of claimKey: claimValue pairs as returned by the issuer is passed to the evaluation function.
    # See https://github.com/casbin/govaluate/blob/master/MANUAL.md for the syntax.
    claimMapping:
      # This example works if you have a custom group_membership claim which is a list of strings
      admin: "'WireguardAdmins' in group_membership"
      access: "'WireguardAccess' in group_membership"
    # Let wg-access-server retrieve the claims from the ID Token instead of querying the UserInfo endpoint.
    # Some OIDC authorization provider implementations (e.g. ADFS) only publish claims in the ID Token.
    claimsFromIDToken: false
    # require this claim to be "true" to allow access for the user
    accessClaim: "access"
    # Show profile pictures from these origins, see "Profile pictures" below.
    # Leave out to show initials only.
    pictureOrigins:
      - "https://identity.example.com"
  gitlab:
    name: "My Gitlab Backend"
    baseURL: "https://mygitlab.example.com"
    clientID: "<client-id>"
    clientSecret: "<client-secret>"
    redirectURL: "https://wg-access-server.example.com/callback"
    # Without emailDomains every account of this GitLab instance may sign in -
    # on gitlab.com that is anybody. There is no restriction by group.
    emailDomains:
      - example.com
  github:
    # Shown on the sign-in button. Defaults to "GitHub".
    name: "GitHub"
    clientID: "<client-id>"
    clientSecret: "<client-secret>"
    # Must match the callback URL of the OAuth app. Use a path of its own
    # if another provider already uses /callback.
    redirectURL: "https://wg-access-server.example.com/callback/github"
    # Only for GitHub Enterprise Server; leave out for github.com.
    # baseURL: "https://github.example.com"
    # Who may sign in - at least one of these is required, because anybody
    # can create a GitHub account. A user who matches any of them gets in.
    organizations:
      - my-org
    teams:
      - my-org/vpn-users
    # Users as "login:id". Only the id counts - see below for why, and
    # where to look it up.
    users:
      - octocat:583231
    # Who is an admin.
    adminTeams:
      - my-org/vpn-admins
    adminUsers: []
```

### While the identity provider is unreachable

The server starts even if an OIDC or GitLab provider does not answer. It logs an error, and the
sign-in asks the provider again until it has answered; until then it replies with `503`. A wrong
`issuer` or `baseURL` shows up the same way, so check the log after changing it.

### What ties a sign-in to the browser that started it

Every OIDC and GitLab sign-in sends a `nonce`, and PKCE (S256) to a provider whose discovery
document offers it; a GitHub sign-in always sends PKCE. The ID token that comes back with the code has to carry that nonce, also when
the claims are read from the UserInfo endpoint, and has to name the same `sub` as the UserInfo
response. A provider that leaves the nonce out of the ID token still works; the log says so at
every sign-in, because such a sign-in is only tied to its browser where PKCE is used.

## Profile pictures

The account button can show the picture an OIDC provider sends in the `picture` claim. It is off by
default: the browser loads the picture from where the claim points, so that host sees the address of
everybody who opens the web UI. To turn it on, list the origins pictures may come from:

```yaml
auth:
  oidc:
    pictureOrigins:
      - "https://identity.example.com"
```

- An origin is `https://host` or `https://host:port`, without a path or wildcard. It does not have to
  be the issuer's: Google, for example, serves them from `https://lh3.googleusercontent.com`.
- The listed origins are added to `img-src` of the `Content-Security-Policy`, and nothing else is.
  If the picture host redirects, list the target of the redirect as well.
- The claim is used if it is a plain `https` URL of at most 2048 characters on a listed origin.
  `http`, `data:` and other URLs are ignored. The image is requested without a referrer.
- The claim is read at sign-in, like the name: a new picture, or a changed setting, shows after the
  next sign-in. It comes with the `profile` scope, from the UserInfo endpoint or, with
  `claimsFromIDToken`, from the ID token.
- Only your own picture is shown, to you. It is kept with your session, not in the list of users.

Without a picture, or when it does not load, the button shows your initials. GitLab and GitHub
providers, basic and simple auth always show initials.

## Access policies

Which networks somebody's devices may reach can depend on who they are. The networks are configured
under `vpn.policies` (see [Configuration](./configuration.md)), and a rule per policy decides who is
in it:

```yaml
auth:
  oidc:
    # ... issuer, clientID and the rest as above
    policyMapping:
      # the same claims and the same syntax as claimMapping, one rule per policy
      contractors: "'Contractors' in group_membership"
      staff: "'Staff' in group_membership"
```

Every rule that comes out `true` puts the person in that policy, so they can be in several - a rule
per policy is why, where `claimMapping` can only give one value to a name. Only `true` counts: a
rule that returns a string does not name a policy, or a claim of the provider could decide which
networks somebody reaches.

Which policies somebody is in is worked out at their sign-in and remembered until the next one - the
server has no way to ask the provider in between. A group that is taken away therefore takes effect
when they sign in again, as an admin right does today.

Somebody in no policy, and everybody signing in through basic or simple auth, keeps `vpn.allowedIPs`.

**A rule over a claim the provider did not send does not apply.** Keycloak, Dex and others leave a
claim out when it is empty, so somebody who is in no group has no `groups` claim at all. Their
sign-in goes through, the rule counts as not matched - also a negated one such as
`!('Guests' in groups)` - and the log names the rule and the claim. This holds for `claimMapping`
too: no `admin`, and no claim for `accessClaim`, so a server that asks for an access claim still
refuses them. Up to v1.6.0 such a sign-in was refused with a `400`, and the person kept the policies
of their last sign-in. Now they are in no policy and their devices may reach `vpn.allowedIPs`. If
that is more than a policy gives, keep people without a group out with `accessClaim`, or narrow
`vpn.allowedIPs` to what everybody may reach.

The admin page shows which policies somebody ended up in, which is how a rule is checked against
what the provider actually sends.

## Changing your password

With `basic` or `simple` auth the password comes from the config file, which only an admin can edit.
Somebody signed in that way can now set their own instead, under *Account settings* in the account menu (the round button with your initials), tab *Password and two-factor*:

- The **config file stays the list of who may sign in.** A password is only ever stored for a user it
  lists, so a stored password can never create an account.
- What they set is kept as a bcrypt hash in the `users` table, together with the configured entry it
  was set against. While that entry is unchanged, their password is the one that counts and the
  configured one stops working.
- While the database cannot be read, nobody listed in the config file signs in with a password and
  no action that asks for one goes through: the server cannot tell whether the configured password
  is still the one that counts, and does not guess.
- **An admin editing the entry in the config file takes it back**: the stored password was set
  against an entry that is no longer there, so it is ignored and the configured password counts
  again. That is how a password is reset - there is no other way in, by design.
- **The admin account from `adminPassword` follows the same rule**, with the configured password as
  its entry: once the admin has set a password of their own, that one signs in and `adminPassword`
  does not, also after a restart and on every replica. To take it back, set a *different*
  `adminPassword` - starting again with the same one changes nothing. The server says at start when
  the admin has a password of their own.
- Changing it **ends every other session** of that person **and revokes their API tokens**.
  Whoever knew the old password may be holding a session, or have made a token with it.
  A sign-in with the old password that is under way at that moment, or still waiting for its second
  factor, gets no session either and is asked to sign in again. For the second factor that is
  looked at before the code, so a code or recovery code is not used up by it. A second step whose
  password was given to v1.6.0, during an upgrade, is completed as that version would have.
- It is stored as **bcrypt**, which salts every hash itself: the salt is part of the stored string,
  so the same password set by two people does not look the same, and one precomputed set of hashes
  cannot be tried against the whole table. The configured entries are whatever an admin wrote -
  `htpasswd` also writes unsalted SHA-1 (`{SHA}`), which is why `htpasswd -nB` (bcrypt) is the one
  to use there.
- A password set here has to be at least 10 characters and at most 72 bytes, which is all bcrypt
  takes. The configured entries are not held to that:
  those are an admin's business, and refusing them at sign-in would lock people out.
- **Five wrong passwords** - here, when turning the second factor off or when replacing the recovery
  codes - stop the password from being checked for 15 minutes after the last wrong one. A stolen
  session must not be a way to guess the password. Only somebody signed in as the person can use
  them up, and signing in is not affected.

Their devices are unaffected either way - a tunnel does not use anybody's password.

With an identity provider there is nothing here to change: the password is theirs, and the page says
so rather than pretending otherwise.

## Passkeys

A passkey is a credential the browser holds - in a laptop's own authenticator, on a phone, on a
security key - and it is the better second factor, because it is bound to this site. A page
pretending to be this one cannot ask for it, and there is nothing a person can be talked into reading
out over the telephone. Somebody signing in with `simple` auth can register one under *Account settings*, *Password and two-factor*,
as many as they like: one to carry, one in a drawer.

- A credential id that is already registered is refused, whoever is asking. An authenticator picks
  its own credential ids, so without that rule somebody could register the id of another person's
  passkey and take their second factor away.
- It is asked for **after the password**, like a code. Which of the two a person uses is up to them;
  the sign-in page offers both when both are set up.
- **Registering the first one ends every other session** of that person and revokes their API
  tokens, as turning on the code from an app does: a passkey makes the password alone no longer
  enough. Further passkeys leave both alone.
- **Registering one asks for the password**, as turning the second factor off does: a browser left
  signed in, or a stolen session, would otherwise be enough to add one and lock the owner out.
- **Removing one asks for the password** too, for the same reason. Removing the last one hands the
  account back to the password alone, and the question says so.
- **A passkey can be renamed.** The name is the person's own label, and a drawer key that moved to a
  keyring should not have to be registered again to say so. Only the name changes: the credential
  and the sign count stay as they are, so a renamed passkey signs its owner in exactly as before.
- The credential itself never leaves the browser. The server keeps the public half, the name the
  person gave it, and how often it has been used - the count is what gives a cloned authenticator
  away.

!!! note

    **Passkeys need HTTPS.** No browser will make or use one on a page served over plain `http://`,
    localhost aside - that is the WebAuthn specification, not a choice made here. Serve the web UI
    over TLS, or behind a proxy that does; the page says so rather than offering a button that
    cannot work.

Which host the passkey is bound to comes from `externalHost`. Behind a reverse proxy that is the
name people type, which is what it has to be: the `Host` header is whatever reached the server. With
no `externalHost` configured, the request's host is used instead, and the server says so at startup:
a passkey registered under one name is not offered under another, so whoever registers one through a
second name - or through a proxy that passes a different `Host` on - ends up with a credential the
sign-in page will not ask for.

The port of the site is taken from the request when `externalHost` has none, but only from a request
for that same host. If the web UI is reached on another port than 443 through a proxy that does not
pass the `Host` header on, write the port into `externalHost` (`vpn.example.com:8443`).

## Two-factor authentication

Somebody signing in with `simple` auth can ask for a code from an authenticator app on top of their
password, on the same tab. It works anywhere, including over plain HTTP, which is why it is
here beside the passkeys. It is TOTP - RFC 6238, six digits, thirty seconds - so every
authenticator app does it, and the server checks the step before and after the current one, because
phones and servers rarely agree on the second.

- **Setting it up asks for a code before it counts.** Until that code arrives, the secret is stored
  but nothing is asked of anybody: a QR code somebody walked away from locks nobody out.
- **Turning it on asks for the password** along with the code, as turning it off does. A session
  alone is not enough: a browser left signed in, or a stolen session, could otherwise turn it on,
  end the owner's sessions and lock them out.
- **Turning it on ends every other session and revokes the API tokens** of that person. They were
  opened with the password alone, which is exactly what is no longer meant to be enough. The
  browser it was turned on in stays signed in.
- **A code signs in once.** It is good for the current thirty second step and the one either side,
  so that phones and servers need not agree on the second, but the step it was accepted at is
  remembered and nothing up to that step is taken again (RFC 6238 §5.2). The code that turned the
  second factor on counts as used too: the first sign-in afterwards needs the next one.
  With several replicas the database decides which of two sign-ins with one code was first, and
  the same holds for a recovery code and for the answer to a passkey challenge.
- **Ten recovery codes** come with it, shown once. Each signs in once and is used up by it. Only
  their hashes are kept, so nothing here can show them again - and they are hashed with SHA-256
  rather than bcrypt, because they are long random strings and ten slow hashes per attempt would be
  a way to hold the server up.
- **A fresh set can be asked for at any time**, on the same tab, and it asks for the
  password for the same reason turning it off does. The old codes stop working the moment the new
  ones are made. The authenticator app is not touched - the shared secret stays, so nothing has to
  be scanned again, and a code that has just signed somebody in stays used up. It is recorded as
  `user.recovery_codes`, with how many were left beforehand and never the codes themselves.
- **Turning it off asks for the password**, so that a browser left signed in is not enough to take
  it away.
- **The authenticator app and passkeys are set up and removed separately.** Turning the app off
  leaves the passkeys, which are still asked for; somebody who started with a passkey can add the
  app, and with it recovery codes, at any time.
- **An admin can remove it** for somebody whose phone is gone, from the user list under _admin_:
  the authenticator app, the recovery codes and every passkey.
  Their password alone then signs them in again, so it is as much trust as handing out a password -
  and it is recorded as `user.two_factor_reset`. It ends every session of that person and revokes
  their API tokens, and it needs the admin's web session: an API token, even an admin's, cannot do it.

When the storage cannot be read at the moment of a sign-in, a second factor is asked for anyway:
the password alone must not be enough just because the database did not answer. Until it does,
nobody signs in with a password.

The password step and the code step are two requests. Between them the browser holds a cookie that
says whose password was right and expires after five minutes; it is not a login, and nothing reads
an identity out of it. A code posted without that step sends the browser back to the sign-in page.

The secret is stored as the authenticator app needs it - a shared secret cannot be hashed, or
neither side could compute the same code. It is worth the same care as the device keys in the same
database.

!!! note

    This is for `simple` auth, the sign-in page. `basic` auth is the browser's own username and
    password dialog, which has nowhere to ask for a second one: it refuses an account that has a
    second factor rather than letting the password alone sign it in, and nobody signed in with it
    can set one up. With an identity provider, the second factor belongs there.

## Sessions

Signing in creates a session, and the cookie the browser gets carries **nothing but its id**. Who
signed in, and what their identity provider said about them, is kept by the server.

That is what makes a session something the server can end:

- **Signing out** ends it, rather than only dropping the cookie. A cookie that was copied elsewhere
  stops working with it.
- **Revoking a user's access** or **deleting a user** ends every session they have, along with their API
  tokens (and, for a deletion, their devices). A revoked user is also refused at the next request of
  any session that somehow survives, and at sign-in. The admin user list marks them **Access revoked**
  until a block on one of their devices is lifted.
- **A request that was already under way** when its session or token ended is refused as well. The API
  asks again once it has read the request, and once more before it adds a device or hands out a token,
  so nothing is created for somebody who was just signed out. Such a request gets `unauthenticated`
  (HTTP 401), or `permission_denied` (403) when the access of the user was revoked.
- It takes effect **everywhere at once**: a session is read from the storage on every request, so
  there is nothing to tell the other replicas.

A session lasts as long as `auth.sessionStore.maxAge` (30 days by default) and is removed once it
has expired. Along with it the server keeps what the browser said about itself and the address it
came from, so that somebody can tell their own sessions apart; the id itself is stored only as a
hash, so whoever reads the database learns which sessions exist, not how to use them.

!!! note

    **Upgrading signs everybody out once.** Their cookies carry an identity, which this version no
    longer reads - it wants a session id, and there is none. They sign in again and are on the new
    scheme.

### Sessions

The *Sessions* tab of *Account settings* (`/account/sessions`) lists every browser that is signed in as you: what it said it was,
the address it came from, when it signed in and when it was last used. The one asking is marked
**This browser**.

- **Sign out** on a row ends that one session, at once and everywhere. Do that for a session you do
  not recognise, or for a computer you left signed in somewhere.
- **Sign out everywhere else** ends all of them but the one you are looking at, which is the thing
  to reach for after a password went through the wrong hands.

Everybody manages their own sessions; there is no admin view of somebody else's. Taking another
person's access away is a different job, and it takes their devices and their API tokens with it:
that is what [Revoke access](https://github.com/freifunkMUC/wg-access-server#taking-somebodys-access-away)
in the admin user list does.

What this does *not* do: end a tunnel. A device keeps connecting whether or not anybody is signed
in - that is what [blocking a device](index.md#device-access) is for. A session is the web UI and the
API: adding devices, downloading their configuration, and whatever else the person may do.

## What the server remembers about a sign-in

A sign-in writes a row: the identifier the provider uses for the person, which provider it was, their
display name and email address as the provider reports them, and the time. It is replaced at every
sign-in, so it always describes the last one.

The server needs this because much of its work happens while nobody is signed in. The device list,
DNS zone and firewall rules are built by background jobs or after a restart. The stored identity
also supplies the groups used by access policies; those claims are available from the identity
provider at sign-in.

Two things follow from it:

- The admin page shows when somebody last signed in, and it lists people who have signed in but have
  not added a device yet.
- Deleting a user removes that row along with their devices and their API tokens.
- The row also records that an admin revoked somebody's access, which is what keeps them from signing in.

Name and email address were already stored with every device, so nothing is kept that was not kept
before - except for a person who has no device at all.

### One identifier, one provider

Devices, the row above, the access policies and the DNS names all name a person by the identifier
their provider uses - nothing else. Two providers that hand out the same identifier would make two
people one: whoever signs in second would get the devices of the first. So **a sign-in is refused
when its identifier already belongs to somebody of another provider**, with a `403` that says so and
a warning in the log naming both providers.

- Which provider somebody belongs to is the one in that row. For somebody who has not signed in
  since the row was introduced, it is the provider their devices were added through.
- Basic and Simple Auth count as one: both check the users the configuration lists.
- An identifier is compared exactly. MySQL and MariaDB find `alice` for `Alice`, `álice` and a few
  more with their default collation; such a sign-in is refused rather than taken for the person
  already there.
- **Renaming a provider** - the `name` of an `oidc`, `gitlab` or `github` backend - makes everybody
  who signed in through it somebody of another provider. Keep the name. Deleting a user in the web
  UI frees their identifier, along with their devices and their API tokens.
- **A provider without a `name`** runs under a default: `OIDC` for `auth.oidc`, `GitLab` for
  `auth.gitlab`, and the key for a provider under `auth.multiple`. Up to v1.6.0 `auth.oidc` and
  every `gitlab` provider without a name stored their users with no provider at all, which this
  check cannot tell from "unknown". Their users are recorded under the default at their next
  sign-in, and their sessions and API tokens keep working as long as only one provider is without a
  name. Write the default into the configuration as its `name`, so that it stays - exactly the
  default: under it the sessions and API tokens from before keep working, as long as it is the only
  provider that has no name or its default as name. Under any other name they are refused, and the
  API tokens have to be made again.

### How long access outlasts a removal

Revoking a user in the web UI ends their sessions and tokens at once and records that their access
was revoked: they are refused at sign-in, and on every request of a session or token that is still
around, until an admin lifts a block on one of their devices. Deleting a user ends their sessions and
tokens too, but forgets that record along with the user, so whoever the provider still lets in signs in
again as a new user. What reaches a session or an API token that already exists from *outside* the web
UI - the configuration or the identity provider:

| Change | Web session | API token |
| --- | --- | --- |
| Removed from `simple.users`/`basic.users` | Refused at the next request after the server was restarted with the new configuration | Same |
| Identity provider removed from the configuration, or renamed | Refused at the next request after the server was restarted with the new configuration; works again when the provider is put back | Same |
| Admin rights taken away: `adminUsername` changed (Simple/Basic) | At the next request after the server was restarted with the new value | Same |
| Demoted, removed from a group or `accessClaim` withdrawn at an OIDC provider, GitHub organization or team | Stays valid until `sessionStore.maxAge`, with the claims it had at sign-in (`accessClaim` is checked against those) | Stays valid until it expires, with the claims of the session that created it |

For an identity provider, the user stays signed in with those rights until the session ends. To end
them sooner, revoke their access in the web UI, and remove them at the provider as well.

If a demotion at the identity provider has to take effect within a set time, shorten
`sessionStore.maxAge` (for example `24h`: users sign in once a day) and set `apiTokenMaxLifetime` to
match (`24h`). Then neither a session nor a token can outlast the claims of its sign-in by more than
that. Both apply to what already exists: a session or a token older than the new value stops
working with the restart. Scripts using a token have to be given a new one that often.

## API tokens

With `enableApiTokens: true`, users can create tokens on the *API tokens* tab of *Account settings* (`/account/tokens`) in the web UI and use the API from scripts without a browser session:

```sh
curl -H "Authorization: Bearer wgas_..." -H 'Content-Type: application/json' -d '{}' \
  https://wg-access-server.example.com/api/proto.Devices/ListDevices
```

A token acts as the user who created it and may do what they may do in the web UI - an admin's
token has admin rights - except manage the account itself (see below). It works for the API under
`/api` only, not for the web UI.

- **What is stored:** only a SHA-256 hash of the token. The token itself is shown once, when it is
  created. Every token starts with `wgas_`, so a leaked one is easy to recognise, for secret scanners
  too.
- **Rights are checked on every request**, the way they are for a web session: a token carries the
  identity its owner had when creating it, and the server checks that identity against the current
  configuration. For Simple and Basic Auth, admin rights come from `adminUsername`, so a user who is
  no longer the configured admin loses them on their tokens too. For OIDC, a token is refused once
  the configuration requires an `accessClaim` its identity does not have.
- **Changes at the identity provider do not reach a token.** The claims of an OIDC user are those
  from the login the token was created in - just like a web session, only that a token can live
  longer. To take access away from somebody at once, revoke their access or delete the user in the web UI,
  or revoke the tokens under *All tokens*.
- **Lifetime:** a token expires after 30 days, 90 days, a year or never, as chosen when creating it.
  With `apiTokenMaxLifetime` set (default: no cap), no token lives longer than that after its
  creation: creating one that never expires, or expires later, is refused, the web UI offers only
  choices within the cap, and a token already made stops working once it is older than the cap,
  whatever expiry it was given. The list shows the expiry that applies.
  Users can revoke their own tokens, admins every token (listed under *All tokens*). Deleting a user
  revokes their tokens too. A revoked or expired token stops working immediately, on every replica.
- **A token cannot create further tokens.** Otherwise a leaked token could outlive its expiry
  through the tokens it created. Creating a token needs a web session.
- **A token cannot manage the account.** Changing the password, setting up or turning off the second
  factor, replacing the recovery codes, adding, renaming or removing a passkey, ending sessions and,
  for an admin's token, removing somebody else's second factor are refused with `permission_denied`.
  So is deleting a user who has a second factor or a password of their own, because that forgets
  both; an admin's token still deletes everybody else, such as the users of an identity provider.
  Otherwise a leaked token could become the account: set a second factor its owner does not have, or
  sign them out of the browser they would notice it from.
  Listing sessions and passkeys still works, it changes nothing.
- **Changing the password and turning the second factor on revoke every token** of that person. A
  token made with the password alone would otherwise stay a way in without it. They have to be
  created again afterwards.

Requests with a token that does not work get a `401` (a disabled feature too), an owner who has lost
access a `403`. Creating and revoking tokens is recorded in the [audit log](./audit.md), and so is
which token made a change.

## GitHub

GitHub does not offer OpenID Connect for signing in users, so it has a backend of its own rather than
an `oidc` configuration.

1. Create an OAuth app: for a personal account under *Settings → Developer settings → OAuth Apps*,
   for an organization under *Organization settings → Developer settings → OAuth Apps*.
2. Set the *Authorization callback URL* to your `redirectURL`, e.g.
   `https://wg-access-server.example.com/callback/github`.
3. Put the client ID and a client secret into the `github` section and restrict who may sign in with
   `organizations`, `teams` or `users`. The server refuses to start without any of them: anybody can
   create a GitHub account, and every one of them could otherwise add VPN devices.

Some things worth knowing:

- **Organizations and teams** are checked with the `read:org` scope, which is only requested when
  they are configured. Only an *active* membership counts, a pending invitation does not. If the
  organization restricts third-party access, an owner has to approve the OAuth app first - until then
  GitHub does not show the memberships to it, and signing in fails.
- **Users** in `users` and `adminUsers` are written as `login:id`, and only the numeric id is
  matched. A GitHub user can rename their account or delete it, and somebody else can then register
  the old login - with a login alone they would get the access, or the admin rights, of the person
  it was meant for. The id of a login is at `https://api.github.com/users/<login>` (for GitHub
  Enterprise Server `<baseURL>/api/v3/users/<login>`). The login is only there for whoever reads the
  configuration: somebody who renamed their account keeps their access, and the server warns that
  the configuration names them by their old login. An entry without an id stops the server at
  startup.
- **Devices belong to the GitHub account id**, not the login, so they stay with the account across
  a rename. Accounts of a GitHub Enterprise Server are kept apart from github.com ones.
- The primary email address is shown in the web UI if GitHub verified it.
- As with every provider, membership is checked when signing in. Removing somebody from the
  organization takes effect when their web session ends (`sessionStore.maxAge`), and their API tokens
  keep working until they expire. Revoking their access in the web UI ends their sessions and tokens at
  once and keeps them from signing in again; deleting the user removes their devices and tokens too,
  but they can sign in again while GitHub still lets them in.

## Login throttling

Failed logins to the Simple Auth and Basic Auth backends are slowed down: after a wrong password the
next attempt for that username waits, and the wait doubles with every further failure, up to 10 seconds.
A successful login clears it, and a username that has not been tried for 15 minutes is forgotten.
Failed attempts are logged with the username and the remote address.

Parallel requests do not shorten the wait: for each username, one client address (IPv6: one /64) gets
one password check at a time and further requests queue behind it. Clients at other addresses are not
queued behind them. Behind a reverse proxy, set `trustedProxies`; otherwise all clients share the
proxy's address and therefore one queue, so that somebody sending many requests for a username delays
everybody else signing in with it. The same holds for everybody behind one NAT address and for one IPv6
/64 - which, with the default `vpn.cidrv6`, is all VPN clients reaching the web UI over IPv6.

The queues are short. Three requests for one username from one client address are let in. Over all
usernames, one client address may have eight requests at their password check and sixteen that are held
back - sitting in the delay after failed attempts, or queued behind such a request. The two are counted
apart, so that guesses being delayed do not keep out somebody at the same address who has nothing to
wait for. In total 256 requests are let in, and one waits a minute at most. One beyond that is
answered with `429 Too Many Requests` and a `Retry-After` header **without its password being checked**:
it is not a failed attempt, costs nobody a guess and does not lengthen the delay. Somebody sharing an
address with a person sending such requests can therefore be asked to try again, or wait up to half a
minute, but no longer. A request whose client has gone away is dropped from the queue unchecked.

When requests are refused because of the limits of one address, the log says so, at most once a minute,
and names `trustedProxies`: an address that sends that much is usually a reverse proxy that is not
listed there, so that all of its clients are taken for one.

The second step is different: after 10 wrong codes or passkeys it is refused for 15 minutes after the
last wrong one, and the right password does not give the attempts back. A delay alone is not enough
there, because six digits are only a million guesses and parallel requests all wait at once. Only
somebody who knows the password can use up these attempts, so the limit cannot lock anybody else out.

Usernames longer than 256 bytes and passwords longer than 1024 bytes are refused without being checked,
counted or logged.

There is deliberately no lockout after N wrong passwords: it would let anyone keep the admin account
locked simply by failing to log in on purpose. The failure counters are also kept per username rather than per client
address: an attacker who changes addresses does not start over with a short delay.

The counters live in the process, so in an HA setup every replica keeps its own. OIDC and GitLab logins
are handled by the identity provider and are not affected.

## OIDC Provider specifics

### Active Directory Federation Services (ADFS)

Please see [this helpful issue comment](https://github.com/freifunkMUC/wg-access-server/issues/213#issuecomment-1172656633) for instructions for ADFS 2016 and above.
