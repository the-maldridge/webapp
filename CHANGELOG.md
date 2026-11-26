# Changelog

A list of the changes worth knowing about before upgrading. The format follows
[Keep a Changelog](https://keepachangelog.com/).

This is alpha software. The numbers are `[major].[minor].[patch]`, but before `v1.0.0`
no release is promised to be compatible with the previous one, and a breaking change may
ship under any of the three positions. The version is not a stability guarantee; the
entries below it are, which is why breaking changes are marked **Breaking** and given
the old and new signatures.

## Unreleased

### Added

- `auth.CookiePolicy.CSRFName` names the CSRF cookie per application. It defaults
  to `auth.DefaultCSRFName` (`csrf_token`), which is the unchanged name for
  anything that does not set it. The name matters because the browser's cookie
  jar is keyed by host and ignores ports: two applications on one host, even on
  different ports, overwrite each other's `csrf_token` cookie, and the second one
  to answer fails every state-changing request from the first. `InstallAuth` now
  derives the CSRF cookie name from the environment prefix the same way it
  derives the session cookie name, so a prefixed application issues
  `<prefix>_csrf_token` and two applications on one host stop colliding. The
  form field that carries the token stays `csrf_token`; only the cookie is
  renamed. An application that read the cookie under its literal name while
  running with a prefix must now read the prefixed name; the `auth.CSRF(request)`
  helper handles either without change.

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
  real bucket behind an environment gate.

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
