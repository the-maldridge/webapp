# Changelog

A list of the changes worth knowing about before upgrading. The format follows
[Keep a Changelog](https://keepachangelog.com/).

This is alpha software. The numbers are `[major].[minor].[patch]`, but before `v1.0.0`
no release is promised to be compatible with the previous one, and a breaking change may
ship under any of the three positions. The version is not a stability guarantee; the
entries below it are, which is why breaking changes are marked **Breaking** and given
the old and new signatures.

## Unreleased

## v0.0.6 - 2026-12-27

The new `oidc` module is tagged separately, as `oidc/v0.0.1`.

### Added

- **HTTP Basic can be turned off.** `auth.WithoutBasicAuth` leaves passwords
  working in the login handler and `Authenticate`, ignores `Authorization:
  Basic`, and stops inviting it on a 401. Without the option nothing changes.
- **Disable and sign-out on the `adminui` user page.** An account can be
  disabled and enabled, and, with server-side sessions, an identity can be
  signed out of every device.

  **Breaking (for theme test suites):** a theme that replaces `user.p2` needs
  the same forms to pass `adminuitest.Check`. Such a theme must require this
  release, or its new forms post to routes that do not exist.
- **Applications can issue their own sessions.** `auth.WithSessionMechanism`
  declares the `AuthedBy` an application passes to `IssueSession`. Those
  sessions read their groups from the database on every request, and `adminui`
  lists the people who have them.
- **More on the sign-in page.** `login.p2` takes `usernameLabel`,
  `signInProviders` and `signInLinks` (`webapp.SignInLink`).

  **Breaking (for theme test suites):** `themetest.Check` now fails a theme
  that does not render them.

- **Single sign-on, in a new module `github.com/the-maldridge/webapp/oidc`.**
  `oidc.New` and `Install` add the authorization code flow with PKCE and
  `private_key_jwt`, and sign-out at the provider. `oidc/oidctest` is a provider
  to test against. It receives back-channel logout at
  `oidc.BackChannelLogoutPath`, which the provider has to be told about.

- **What it needed in the core**, usable by any external sign-in:
  `App.SetSignInRoutes` points themes at your sign-in and sign-out and redirects
  signed-out browsers there; `auth.WithoutPasswords` removes password logins;
  a session with `AuthedBy` of `auth.MechanismOIDC` reads its groups from the
  database on every request; `Service.SetDisplayName`, the `displayName`
  template variable and `auth.DisplayNameFrom` name an identity that is not fit
  to print; and `Service.Sealer` encrypts short-lived values. `auth_profiles`
  gains a `display_name` column.

- **People are shown by name.** `Service.DisplayNames` looks up names for a list
  of identities, for an application's own pages, and `Service.Profiles` lists
  the profiles one mechanism established. The access control screens show names
  beside identities, and list single sign-on users, who have no account.

  **Breaking (for theme test suites):** `themetest.Check` now fails a theme
  that prints `user.Identity` when a name is available; use
  `displayName|default:user.Identity`. A theme that replaces `adminui` pages
  will fail `adminuitest.Check` until its copies show `acct.Name`,
  `subjectName`, and `memberList`.

- **Server-side sessions, off by default.** `auth.WithServerSessions()` records
  each session in a new `auth_sessions` table so that it can be ended before it
  expires. Signing out then makes a copy of the cookie worthless,
  `Service.RevokeSessions` signs an identity out everywhere, and disabling or
  deleting an account ends its sessions. `Service.IssueSession` returns a
  session's ID, `AuthInfo.SessionID` reports it, `Service.RevokeSession` ends
  one, and `Service.EndSession` is what `LogoutHandler` now does, for
  applications with their own. The cost is one query per signed-in request, and
  a session that cannot be checked is refused.

  Turning the option on signs nobody out: older cookies keep working, and cannot
  be revoked, until they expire. Turning it off again signs out whoever was
  issued a revocable session.

  **Breaking (for applications that write their own migrations):**
  `Service.Models()` includes `auth_sessions` whether or not the option is used,
  and `auth_profiles` has the new `display_name` column. Add both. Applications
  that migrate from `Models()` need do nothing.

### Changed

- `Service.Issue` now refuses an identity that is only whitespace, rather than
  issuing a cookie that no request would accept.

### Fixed

- **Importing `auth` no longer costs a bcrypt at start.** The hash that hides
  whether an identity exists was made by a package initializer, which added
  about 185ms to every launch, command line clients included. It is now made on
  first use.

## v0.0.5 - 2026-12-17

v0.0.4 is retracted. Its tag was removed shortly after it was published, and
this release replaces it. `authware` v0.1.8 is now required, which stops the
LDAP backend panicking on a group value that is not a DN, and has the netauth
backend report an unknown entity as unauthenticated.

### Added

- **TLS, including client certificates.** An application that terminates TLS
  itself no longer leaves the framework: `webapp.WithTLS(certFile, keyFile)`
  turns on HTTPS, `webapp.WithTLSClientCAs(paths...)` names the authorities
  whose client certificates to trust, and `webapp.WithTLSClientAuth(mode)`
  states how insistently to ask for one, using one of `webapp.TLSClientAuthNone`,
  `TLSClientAuthRequest`, `TLSClientAuthVerifyIfGiven`, or
  `TLSClientAuthRequireAndVerify`. The same four settings read from
  `<PREFIX>_TLS_CERT`, `<PREFIX>_TLS_KEY`, `<PREFIX>_TLS_CLIENT_CA` (a
  comma-separated list of files), and `<PREFIX>_TLS_CLIENT_AUTH`. An
  application that sets none of them serves plain HTTP exactly as before.

  The material is read and checked during `New`, so a keypair that does not
  match, a file holding no certificate, and a mode that contradicts the
  configured authorities are construction failures rather than a first
  handshake nobody explains. An invalid `<PREFIX>_TLS_CLIENT_AUTH` is reported
  even when an option overrode it, because a typo in an environment variable
  that silently does nothing is the worst kind of configuration bug.

- **Certificates as a credential.** `auth.ViaCert` is a third way a request can
  arrive authenticated, alongside sessions and header credentials. An
  application installs `auth.CertMechanism` implementations with
  `auth.WithCertMechanism`, and a mechanism is consulted only for a connection
  whose client certificate the handshake verified, which `auth.VerifiedChains`
  reports. A mechanism decides what a trusted certificate means: which subject
  is which principal, and what a host may do.

- **`RequireCert`, for routes a cookie must not unlock.** `App.RequireCert()`
  and `Router.RequireCert` admit a request only if this very request arrived
  over a connection whose client certificate verified. It is deliberately
  stricter than "this identity once came from a certificate": a session a
  certificate minted keeps working on human routes and does not reach a machine
  route. Where both matter, compose the guards
  (`r.RequireCert(svc.Require(auth.P("potd", "agent"))(h))`). A route table that
  asks for a certificate the listener can never supply is refused at startup
  rather than served as permanent 401s.

- **`auth.WithCertCSRFExemption()`,** off by default. With it, a request that
  authenticated by certificate skips the CSRF check, which is the correct
  answer for an agent posting JSON on a deployment where the transport is under
  the operator's control. Without it the check still applies, and it is
  usually harmless: a client that carries no cookies never triggers it.

- **TLS in tests.** `webapptest.NewAppTLS` builds an application with a
  generated certificate authority, a server certificate valid for 127.0.0.1,
  and `verify-if-given` client authentication, so `Serve` returns an `https`
  URL and the harness can hand a test the three callers that matter:
  `CertClient(cn)` presents a certificate this server issued,
  `UntrustedCertClient(cn)` presents one it has never heard of, and
  `NoCertClient()` is a browser. Certificates are generated per test and the
  handshake is real, because a fabricated `r.TLS` field asserts only that the
  code parses a structure the test made up, including a chain that never
  verified, which is the defect certificate authentication exists to prevent.

- `auth.WithPasswordPolicy(auth.PasswordPolicy{...})` states what a password
  must satisfy before this application stores it. `MinLength` and `MaxLength`
  are in bytes; a `MaxLength` above bcrypt's 72 byte input limit is refused at
  construction, because it is a policy that would silently do nothing past that
  point.
- `auth.PasswordPolicy.Rules`, a slice of `auth.PasswordRule`, for requirements
  the framework has no opinion about and so would not have chosen: that a
  password not contain the username, that it not appear on a list this
  deployment checks. Rules run on credential creation and never on
  verification.
- `auth.RecommendedPasswordPolicy()`: the 12 byte minimum webapp enforced
  before the requirement became the application's to make.
- `auth.ErrWeakPassword`, which every password refusal matches, and
  `*auth.PasswordRejection`, which carries the requirement so a signup form can
  render it instead of parsing an error message.
- `Service.PasswordPolicy()` reports the configured policy, for a signup form
  that has to state the requirement before anyone is turned away by it.

- `WithLoginTitle(webapp.LoginTitle{...})` decides what the login page shows in
  place of the words "Sign in", which a deployment could not change at all.
  Three forms: `Text` for a word the application chose, `Mode`
  `LoginTitleImage` with `FS` and `Path` for a graphic, and `Mode`
  `LoginTitleNone` to print nothing above the form. The zero value is the words
  the framework has always printed, so an application that never mentions this
  sees no change.

  A graphic is read from an `fs.FS` the application embeds, and only the one
  named file is ever served: `fs.Stat` at startup, so a login page with a broken
  image cannot be deployed, and `Content-Type` resolved from the extension
  against a short allowlist (`png`, `jpg`, `jpeg`, `gif`, `webp`, `avif`,
  `svg`), with the sniffed type refusing a file whose contents disagree with the
  name it was given. Over a megabyte is refused, since the login page is the one
  page every visitor loads before they are anyone.

  `Alt` defaults to the site title rather than to nothing. A graphic that is the
  application's name has exactly one useful description, and a login page whose
  heading has no name is worse for a screen reader than one with words in it.

- `webapp.LoginBrandPrefix`, the reserved URL (`/-/brand`) a login graphic is
  served from, so an application that wants to link it somewhere other than the
  login page can name it. Only the exact path of the one configured file is
  routable; nothing else below the prefix answers, including the prefix itself.

- `<PREFIX>_LOGIN_TITLE` is the operator's half: `none`, or `text` optionally
  followed by the words to show, or the name of a graphic the binary already
  contains. Anything else is a startup error listing the three, because a
  mistyped filename that quietly becomes a heading reading `logo.pmg` is a
  defect nobody notices.

- **Groups the database owns, and what a group implies.** A permission can now
  be satisfied by a membership that no session ever carried.
  `Service.GrantGroupPermission(group, perm)` records that a group carries a
  `MODULE:GRANT`, `RevokeGroupPermission` removes it, and
  `Service.ListGroupPermissions()` reports the whole table. The table is
  `auth_group_grants`, one model per pair, unique on `(name, perm)`.

  This exists for the backends that cannot spell a permission. An Apache group
  file is `GROUP: user user`, split at the first colon, so a group name in
  `.htgroup` cannot contain one, and a webapp permission always has a colon in
  it — which made any grant-shaped requirement ungrantable from the file that
  *is* a deployment's access control. Recording that `potd-operators` implies
  `POTD:RESOLVE` closes the gap without asking anyone to abandon the backend
  they run.

- `Service.EffectiveGroups(ctx, identity, credential)` returns every name an
  identity holds that can satisfy a permission: the ones the credential
  presented, the ones `auth_groups` records, and the permissions the implication
  table derives. Implication is one level deep on purpose; see DESIGN §7.9.

- **`Require` now checks the database before it refuses.** The session's groups
  are consulted first, and that shortcut may say yes but not no: a request that
  would be denied is re-checked against `EffectiveGroups` first. A membership
  added while a session was open, and any group a file backend cannot express,
  therefore take effect on the next request instead of the next login.

- `Service.PermitsRequest(r, p)`, the request-scoped counterpart to
  `auth.HasPerm` for callers where a wrong "no" is confusing rather than safe.
  Navigation filtering uses it, so a link is no longer hidden from someone the
  route behind it would have admitted.

- `Service.NewPrincipal(ctx, identity)` creates an identity with no password: a
  principal that can hold memberships and be issued bearer tokens, and that
  cannot sign in with a password because there is none to check. The way an
  automation account should start.

- `auth.NormalizeGroup(name)`, the canonical form of a group name, so an
  administrative screen and the store cannot disagree about what a name becomes.

- **The `adminui` module.** `webapp.WithModule(adminui.Info)` mounts an
  operator screen and a JSON API over the data above: `/ui/admin` for browsers,
  `/api/admin/grants`, `/implications`, and `/tokens` for everything else. It
  owns no tables and writes nothing except through `auth.Service`. Every route
  requires `CORE:ADMIN`, because the screen can add a membership, and a screen
  that can do that is not protected by a narrower gate. Users and groups have
  their own pages, with one card of checkboxes per module built from
  `App.Permissions()`. The screen asks for confirmation before removing
  anything, and neither it nor the API will remove the caller's own
  `CORE:ADMIN` (the API answers 409).

  A user's page also shows the groups a file or directory backend reports, as
  locked boxes.

- Module templates can be replaced one file at a time, by the application with
  `WithTemplateOverrides` or by a theme with `ThemeInfo.Overrides`.
  `adminui/adminuitest.Check` tests that a theme's replacements still carry
  everything the default pages do.

- The groups page also lists the groups of every backend that implements
  `authware.GroupLister`, and says what holds each one.
  `Service.ListBackendGroups` returns the same.

- A backend's group with a space in its name, such as `Domain Users`, can be
  given permissions. `auth.NormalizeExternalGroup` is the rule; database
  memberships still follow `auth.NormalizeGroup` and refuse the space.

- The users page lists every identity that can authenticate: database accounts
  and the users of every backend that implements `authware.UserLister`, with
  what accepts each one. Backends that cannot list are named on the page.
  `Service.ListBackendUsers` returns the same.

- `Service.BackendGroups` reports the groups each non-database mechanism holds
  for an identity, for display.

- `Service.ListGroups` and `Service.GroupMembers` list the groups the database
  knows about and who is in one.

### Changed

- **Breaking (behavior):** the framework no longer decides how strong a
  password has to be. `auth.New` used to refuse any password shorter than 12
  bytes whenever it stored one, at `CreateAccount` and `SetPassword`. It now
  refuses only an empty password and one past the 72 bytes bcrypt reads, and an
  application states anything stricter with `auth.WithPasswordPolicy`. Nothing
  in a caller's code changes, which is exactly the hazard: an application that
  wanted the minimum has to ask for it now.

  | Before | Now |
  | --- | --- |
  | Every `auth.New` enforced a 12 byte minimum | Only `auth.WithPasswordPolicy(auth.RecommendedPasswordPolicy())` does |

  Passwords already stored are unaffected and verification is unchanged, so
  adopting a policy cannot lock out an account whose password predates it.

- Password length is counted and reported in bytes. The old message said
  "characters" while comparing bytes, so a twelve-character password written in
  a multi-byte alphabet was refused with a reason that did not explain itself.

- A production service that stores passwords in its own database and configured
  no policy logs one warning at startup, naming the option that would set one.
  It is suppressed when `WithOnlyMechanisms` dropped the database from the
  password chain, since a deployment verifying passwords in a directory has no
  local policy to configure and a warning it cannot act on is noise.

- The builtin theme's login heading is now drawn from the `loginTitle`
  framework variable instead of being hard-coded, and its stylesheet gained the
  two rules that needs: `.login-brand`, which bounds a graphic by the card
  rather than letting the artwork set the card's width, and `.visually-hidden`,
  the clip pattern, used for the heading of a login page that was asked to show
  no words. The heading is never removed from the document.

  External themes are untouched and ignore `loginTitle` by design, which is what
  keeps both published themes rendering exactly as they did: the framework
  supplies data and a theme owns its markup. A theme adopts it with one
  conditional in its `login.p2`:

  ```django
  {% if loginTitle.Kind == "image" %}
  <h1><img src="{{ loginTitle.Src }}" alt="{{ loginTitle.Alt }}"></h1>
  {% elif loginTitle.Kind == "none" %}
  <h1 class="visually-hidden">Sign in</h1>
  {% else %}
  <h1>{{ loginTitle.Text|default:"Sign in" }}</h1>
  {% endif %}
  ```

  `Kind` is a plain string rather than the framework's `LoginTitleMode`, because
  pongo2 compares values with `==` on the underlying interface and a named
  string type is never equal to a string literal in a template: `{% if
  loginTitle.Kind == "image" %}` would take its else branch forever, quietly.

  Construction logs one warning when an application configured a graphic or
  asked for no heading and the active theme never reads the variable, since a
  setting that visibly changed nothing, with nothing said about why, is the
  failure mode this framework keeps refusing.

- **Revoking a database membership takes effect on the next request.** Sessions
  from the database mechanism no longer trust the groups sealed into the cookie;
  they are re-read from `auth_groups` each time, which costs one query per
  signed-in request. If that read fails the request holds no groups. Sessions
  from other mechanisms are unchanged. The mechanism name `database` is now
  reserved. An application that passes `Service.Issue` a user marked
  `AuthedBy: "database"` with groups that are not in `auth_groups` will find
  those groups gone on the next request.

### Fixed

- A POST with no request body no longer fails with a 500. The body limit was
  applied unconditionally, and `http.NewRequest` with a nil reader leaves
  `Request.Body` nil, so wrapping it produced a body that panicked on first
  read and the recoverer turned a normal zero-length POST into an internal
  error.

## v0.0.3 - 2026-11-28

### Changed

- **Breaking (for prefixed applications):** `InstallAuth` derives the CSRF
  cookie's name from the environment prefix, the same way it derives the session
  cookie's, so a prefixed application now issues `<prefix>_csrf_token` instead of
  `csrf_token`. The browser's cookie jar is keyed by host and ignores ports: two
  applications on one host, even on different ports, overwrote each other's
  `csrf_token` cookie, and the second one to answer failed every state-changing
  request from the first. The form field that carries the token stays
  `csrf_token`; only the cookie is renamed, and an application without a prefix
  sees no change.

  | Before | Now |
  | --- | --- |
  | Cookie `csrf_token` for every prefix | Cookie `<prefix>_csrf_token`, from `Service.CSRFName()` |

  Code that read the cookie by its literal name must read `Service.CSRFName()`
  instead; the `auth.CSRF(request)` helper handles either without change. Forms
  that are open in a browser across the deploy carry a token for the old cookie
  and fail CSRF once (403) when submitted; reloading the page fixes them.

- **Breaking (behavior):** disabling an account now also refuses its API
  tokens, with `ErrAccountDisabled`. Before, `SetDisabled` stopped the account's
  password and left every token it held working. Re-enabling the account revives
  its tokens. An identity that has tokens but no account (a machine principal)
  is not affected, and sessions already issued to a disabled account still last
  until they expire, as before. Nothing in a caller's code changes; a deployment
  that disabled an account on purpose while keeping its tokens in use must move
  those tokens to an identity of their own before upgrading.

- The CSRF check no longer parses a multipart body to find a form-field token.
  It reads parts in order until the token field, gives up at the first file part
  or after 64 KiB, and puts the bytes it read back in front of the body. An
  upload therefore reaches `blob.PutHandler` (or any handler) as an unread
  stream instead of a copy already spooled to `os.TempDir`. Forms keep
  `{{ csrfInput }}` ahead of their file inputs, as the themes already do; a
  form that puts the token after a file part is refused, and scripts send the
  `X-CSRF-Token` header as before.

### Added

- `auth.CookiePolicy.CSRFName` names the CSRF cookie per application. It defaults
  to `auth.DefaultCSRFName` (`csrf_token`); `InstallAuth` sets it from the
  environment prefix, as described under Changed.

- Flash messages: one-time notices carried across a redirect. `App.Flash(w,
  kind, message)` sets one with a kind of `auth.FlashInfo`, `FlashSuccess`,
  `FlashWarning`, or `FlashError`, and the next page the client renders receives
  it as the `flash` template variable (`flash.Kind`, `flash.Message`). It lives
  in a cookie of its own named after the session cookie (`session_flash` with
  the default prefix), sealed under a key derived from the session key, so
  authentication must be installed. The builtin theme renders it. **A theme must
  render `flash` itself:** the framework takes the flash on the next render
  whether or not the page prints it, so with a theme that does not print it the
  message is lost. The lower-level `auth.Service.SetFlash` and `TakeFlash` are
  exported for code that renders without `App.View`.

- **Breaking (for theme test suites):** `themetest.Check` runs a new
  `flash-rendered` subtest. It renders `@core/base.p2` with a flash of each kind
  and fails a theme whose layout does not print `flash.Message`, prints it
  unescaped, or renders all four kinds identically. A theme that passed before
  fails after upgrading until its base layout renders the flash; the builtin
  theme's `base.p2` has the minimal form. `themetest.Flash` and
  `themetest.FlashKinds` are the values it renders with, mirroring `auth.Flash`
  and the `auth.Flash*` kinds.

- `webapp.Stopper` (`Stop(ctx) error`), a module capability. `Close` stops every
  module that implements it after the server has stopped taking requests and
  before the database closes, in reverse load order so a module stops before the
  modules it depends on. Each `Stop` gets the shutdown timeout; errors are logged
  and joined into `Close`'s result without skipping the remaining modules. A
  module with a background worker or hijacked connections (WebSockets) uses it
  so that their last writes do not run against a closed database.

- `webapp.WithRouteBodyLimit(method, path, n)` and `Config.RouteBodyLimits` set
  one route's request-body limit in place of `MaxBodyBytes`, so an upload route
  can take large bodies while every other form keeps the small default. The
  match is on the method and the **exact** path, before routing, because the
  CSRF check runs ahead of the router and has to see the limit: a route with URL
  parameters cannot be given its own limit this way.

- A `datetime` template filter that accepts a `time.Time` or a `*time.Time`.
  pongo2's own `date` filter accepts only `time.Time`, so a nullable timestamp
  column fails at render time, and only once the value is non-nil.
  `{{ t|datetime }}` renders with `tmpl.DefaultDatetimeLayout`
  (`2006-01-02 15:04`), `{{ t|datetime:"15:04" }}` takes a Go layout, and a nil
  or zero time renders as the empty string. The zone is the process's (`TZ`).

- `webapptest.App.Serve` starts the application on a loopback port and returns
  its base URL, shutting it down through `t.Cleanup`; `App.LiveClient` reaches
  it with the same cookie jar as `Client`, so `SignIn` and CSRF tokens carry
  over. They are for handlers that hijack the connection, which the in-process
  client cannot drive. `SignIn`'s documentation now says the groups it takes go
  into the session cookie only: `HasPerm` and bearer tokens read the store and do
  not see them.

- `webapp/blob`, a building block for storing and serving binary objects. It is
  not a module: no templates, no navigation, nothing that renders — an
  application that accumulates files imports it the way it imports `db`. The
  core is a streaming store contract (`Put`, `Get`, `Stat`, `Delete`, with an
  optional presigner) that never buffers a whole object, plus upload and serve
  handlers built on it. Uploaded bytes are hashed and type-sniffed on the way in,
  and only those derived values are trusted on the way out: the served
  `Content-Type` comes from the stored bytes, files render inline only when their
  sniffed type is on an explicit allowlist (`image/svg+xml` deliberately absent),
  everything else arrives as an attachment with `X-Content-Type-Options: nosniff`.
  Keys are validated against a grammar that rejects traversal and hidden
  sidecar-shaped names, and the filesystem backend layers `os.Root` on top so the
  upload directory cannot become a hosted-pages directory. Ships with the
  filesystem backend, a `blob/catalog` decorator that keeps a queryable database
  inventory over any store (key uniqueness, search, `Reconcile`), and a
  `blobtest` conformance suite every backend can run. See DESIGN §16.

- `github.com/the-maldridge/webapp/blob/s3`, an S3-compatible blob backend in a
  module of its own so the object-store client stays out of the framework's
  dependency tree. Applications import it directly; `blobtest` covers it against a
  real bucket behind an environment gate. It is versioned and tagged on its own
  (`blob/s3/v…`), against this release, so it is fetchable only once that tag
  exists.

### Fixed

- `APIToken.LastUsedAt` is written. It was documented as updated at most once a
  minute, but nothing wrote it. The update is conditional, so concurrent requests
  with one token make one write between them, and a failed write is logged at
  debug level without failing the request.
- `App.Run` closed the database right after the server shut down, while module
  goroutines and hijacked connections could still be writing. Modules now stop in
  between (see `Stopper` above); `Close` is still safe to call twice and stops
  modules only once.

## v0.0.2 - 2026-11-14

### Changed

- **Breaking (for implementors):** `auth.Mechanism` interfaces are now aliases of
  the interfaces in `github.com/the-maldridge/authware`, which the framework
  already depended on. `Mechanism` is `authware.Authenticator` and
  `TokenMechanism` is `authware.TokenAuthenticator`.

  Nothing changes for an application that only *uses* authentication. It changes
  any type that *implemented* one of these interfaces, because the method names
  differ:

  | Implemented in `v0.0.1` | Now required |
  | --- | --- |
  | `Verify(ctx, identity, password) error` | `AuthUserPassword(ctx, identity, password) error` |
  | `Groups(ctx, identity) (map[string]struct{}, error)` | `UserGroups(ctx, identity) (map[string]struct{}, error)` |
  | `ResolveToken(ctx, token) (string, map[string]struct{}, error)` | `AuthToken(ctx, token) (authware.User, error)` |

  `Name()` is unchanged. `AuthToken` returns a single `authware.User` (identity,
  groups, and optionally `AuthedBy`) instead of an identity and a group set.

  The reason: the two interfaces had the same method sets under different names,
  which is invisible to a reader and fatal to a consumer. Every application that
  wanted one of authware's shipped backends (`htpasswd`, `ldap`, `pam`,
  `apitoken`, `netauth`) had to write a three-method forwarding shim first, and
  the shim had no behavior in it. With the aliases, a backend value goes straight
  into `auth.WithMechanism`.

- `Service.AuthenticateToken` normalizes the identity a token mechanism asserts,
  the same lower-casing and trimming every other identity gets, and skips a
  mechanism that resolves to a blank identity rather than authenticating the
  request as the empty user.

- A mechanism's error answering "is this credential correct" is no longer logged
  at warning level. Wrong passwords, unknown accounts, disabled accounts, and a
  token-mechanism's own not-authenticated and does-not-exist errors are skipped
  quietly, so a brute-force attempt does not fill the log. Anything else, a dead
  directory for example, still warns, because that is an outage rather than a
  login screen.

### Added

- `auth.WithTokenMechanism` appends a token mechanism to the bearer-token chain,
  and `auth.WithOnlyTokenMechanisms` replaces it. These are the token-chain
  counterparts of `WithMechanism` and `WithOnlyMechanisms`. The two chains are
  independent by design: an application can verify passwords against a directory
  while machine tokens stay revocable rows in its own database. Note that with
  `WithOnlyTokenMechanisms` the built-in `NewToken`, `ListTokens`, and
  `RevokeToken` still write token rows that nothing reads; a token mechanism owns
  token lifetime and revocation.
- `auth.Service.TokenMechanisms` reports the names of the configured token
  mechanisms, mirroring `Mechanisms`.
- Because `auth.TokenMechanism` is `authware.TokenAuthenticator`, this release
  requires `github.com/the-maldridge/authware` v0.1.7 or later. That is also the
  version that adds the `apitoken` backend, which now drops into
  `auth.WithTokenMechanism` with no adapter.
- The repository carries a `LICENSE` file (ISC). A published Go module without one
  grants no permission to use it.

### Fixed

- The package documentation in `auth/doc.go` described attaching an authware
  backend in a form that did not compile. It is corrected, and the claim is now
  covered by `TestAuthwareBackendNeedsNoBridge`.

## v0.0.1 - 2026-11-10

First tagged release. The framework as a whole: the `App` surface and construction
sequence, namespaced templates and the theme contract, the database handle with
SQLite and PostgreSQL support, sessions, permissions, guards, CSRF, profiles,
modules, input handling, `webapptest`, `testas`, and the example application.
