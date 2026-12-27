# Instructions for coding agents

This repository is **webapp**, a batteries-included server-rendered web framework
in Go: `chi` for routing, `pongo2` for templates, `gorm` for the database.
Applications import it; nothing here is a runnable service.

Before editing anything nontrivial, read `README.md`, then the package doc
(`go doc github.com/the-maldridge/webapp`). `DESIGN.md` is the *why* document,
twelve hundred lines of it: use the index below to jump into it, do not read it
end to end.

## Commands

```bash
gofmt -l .                              # must print nothing
go vet ./...                            # root module only
make vet                                # ALL modules: root, examples, blob/s3, oidc
CGO_ENABLED=1 go test -count=1 ./...    # full suite
make all                                # fmt, vet, build, test
make tidy                               # per-module go mod tidy
```

`CGO_ENABLED=1` is required: the tests open real SQLite databases in
`TempDir`. A run without it fails in a way unrelated to your change.

**Never call a change green after testing one module.** There are four: the root,
`examples/` (`github.com/the-maldridge/webapp/examples`), `blob/s3/`, and `oidc/`. Only
`make vet`, `make build`, and `make test` reach all four. `examples/` is its own
module because it depends on a theme that depends on the framework, so inlining it
would create a cycle; `blob/s3` is its own module for the reason given below. Both
resolve the framework through a `replace` directive during development, so
`GOWORK=off` alone does not prove they build against a published version.

## Module graph

- `github.com/the-maldridge/webapp` — this repository: `webapp`, `db`, `auth`,
  `tmpl`, `themetest`, `webapptest`, `testas`, `theme/builtin`, `internal`,
  `blob`, `blob/catalog`, `blob/blobtest`.
- `github.com/the-maldridge/webapp/blob/s3` — the S3-compatible blob backend,
  own module: minio-go belongs to deployments that use buckets, not to every
  application that imports the framework. Release order is root first, then
  this module against the tag.
- `github.com/the-maldridge/webapp/examples` — the example application, own module.
- `github.com/the-maldridge/webapp/oidc` — single sign-on against an OpenID Connect
  provider, with `oidc/oidctest`, own module: the OIDC libraries belong to
  applications that use it. It has a `replace` to the parent for development, so
  release the root first, then raise the required version and tag this module.
- `github.com/the-maldridge/webapp-bulma` — the Bulma theme, **a different repo**.
  Its templates and vendored CSS are not findable from this checkout.
- `github.com/the-maldridge/webapp-pico` — the Picocss theme, **a different repo**
  as well. Same rule: nothing in it is reachable from this checkout by name.
- `github.com/the-maldridge/authware` — the authentication contract: `Authenticator`,
  `TokenAuthenticator`, `User`, and the backends (`htpasswd`, `ldap`, `pam`,
  `apitoken`, `netauth`). `auth.Mechanism` and `auth.TokenMechanism` are aliases
  of authware's interfaces, so a backend drops in with no adapter.

Dependency direction is inward: `webapp` imports `db`/`auth`/`tmpl`/`theme/builtin`;
none of those import `webapp`. `webapptest`, `testas`, `adminui`, and third-party
themes are leaves: they import the framework the way an application does.
`adminui` is the one shipped module, and it is linked in by the application's own
`WithModule(adminui.Info)` call rather than automatically, because it is a screen
for the most powerful role in a deployment. `go.work` is gitignored on purpose;
without it the theme resolves by published version.

## Task index

| Task | Start here |
| --- | --- |
| Add a page or handler | `go doc github.com/the-maldridge/webapp.App.View`, then DESIGN §4, §8.1, §10 |
| Replace a module's page | `go doc github.com/the-maldridge/webapp.WithTemplateOverrides`, then DESIGN §5.2; changing an `adminui` page means updating the theme copies |
| Guard a route | `go doc github.com/the-maldridge/webapp.Router.Guard`, then DESIGN §7.3, §7.4 |
| Add a module | DESIGN §9 and `go doc github.com/the-maldridge/webapp.ModuleInfo` |
| Add file upload/serve | `go doc github.com/the-maldridge/webapp/blob`, then DESIGN §16 |
| Accept a large request body | `go doc github.com/the-maldridge/webapp.WithRouteBodyLimit`, then DESIGN §8, §16 |
| Report a write's result after a redirect | `go doc github.com/the-maldridge/webapp.App.Flash` and `.../auth.Flash`, then DESIGN §7.7 |
| Stop a background worker or hijacked connections | `go doc github.com/the-maldridge/webapp.Stopper`, then DESIGN §9 |
| Add an auth mechanism | `go doc github.com/the-maldridge/webapp/auth.WithMechanism` and `...auth.Service.TokenMechanisms`, then DESIGN §7.6 |
| Sign in with single sign-on | `cd oidc && go doc .`, then DESIGN §7.10 |
| Add certificate authentication | `go doc github.com/the-maldridge/webapp.WithTLSClientAuth`, `...auth.WithCertMechanism`, `...webapp.App.RequireCert`, then DESIGN §7.8 |
| Grant something a group file cannot express | `go doc github.com/the-maldridge/webapp/auth.Service.EffectiveGroups`, then DESIGN §7.9 |
| Edit memberships, implications, or tokens at runtime | `WithModule(adminui.Info)`, then DESIGN §7.9 |
| Query or migrate | `go doc github.com/the-maldridge/webapp/db`, then DESIGN §6 |
| Write a test | `go doc github.com/the-maldridge/webapp/webapptest` and `.../testas`, then DESIGN §13 |
| Author or change a theme | DESIGN §5.2 and `go doc github.com/the-maldridge/webapp/themetest` |
| See a call shape the build checks | `<package>/example_test.go` (`go doc` does not render examples) |
| Understand a config key | `go doc github.com/the-maldridge/webapp.Config`, then DESIGN §11 |
| Work out why startup failed | DESIGN §12, §9.4 |

`examples/tasks/` is a complete application and its tests are the integration
suite the framework does not otherwise have. When a question is "how does this fit
together in real code", read it before inventing an answer.

## Invariants that change behavior

These are enforced in code and are easy to break by accident.

Identity normalization: every identity is `TrimSpace` then `ToLower`, including
the identity an authware mechanism asserts. Comparisons downstream assume it.

Guards decide from `AuthInfo`, resolved session → bearer → basic. Stamping a user
with `auth.ContextWithUser` by hand still yields 401, because nothing verified it.
Same reason `testas.As` cannot satisfy a guard, and that is deliberate.

The password chain and the token chain are independent. `WithOnlyMechanisms`
drops local passwords only; bearer tokens still resolve against the database, and
`WithOnlyTokenMechanisms` does not touch the password chain. Orthogonality is the
feature (directory passwords plus revocable database tokens). `SetDisabled` is
not chain-specific: a disabled account loses its password *and* its database
tokens (`ErrAccountDisabled`), while an identity with tokens but no account (a
machine principal) is unaffected. Sessions already issued to a disabled account
still last until they expire, unless the service has `WithServerSessions`, which
also ends them on `DeleteAccount`. With it, a session cookie that names a row in
`auth_sessions` is honored only if that row is live and readable, and
`LogoutHandler` revokes it.

Mechanism errors are split: an error answering "is this credential correct"
(`ErrUnknownAccount`, `ErrBadCredential`, `ErrAccountDisabled`, authware's
`ErrUnauthenticated`/`ErrDoesNotExist`) is skipped silently. Anything else, e.g. a
dead LDAP directory, logs a warning. See `expectedRejection` in `auth/service.go`.

Sessions carry groups, but a session from the database mechanism, or from single
sign-on (`auth.MechanismOIDC`), has them
re-read from `auth_groups` when it is resolved, so revoking a membership applies
to the next request (one query per signed-in request; a failed read yields no
groups). The mechanism name `database` is reserved for this. Groups from other
mechanisms exist only in the cookie and change one session lifetime later.
`Require` re-checks a request against `Service.EffectiveGroups` before it refuses
it, which adds database memberships and the permissions `auth_group_grants`
implies. `Service.HasPerm(ctx, identity, p)` reads the store. The request-scoped
`auth.HasPerm` sees neither implications nor database memberships of a backend
session; use `Service.PermitsRequest` when a wrong "no" would hide something the
caller may legally reach, e.g. a navigation link. Implications are cached for a
minute and invalidated by this process's own writes, so a change made elsewhere
propagates within that window; group membership is never cached. See DESIGN §7.9.

Password requirements are opt-in. `auth.New` without `WithPasswordPolicy`
accepts any non-empty password bcrypt can hash in full, because strength is the
deployment's opinion, not the framework's. The policy gates credential creation
(`CreateAccount`, `SetPassword`) and never verification, so adopting a stricter
rule cannot lock out an account that predates it; the login-time hash upgrade
bypasses it for the same reason, which is why `bcryptHash` validates nothing.
Non-empty and the 72-byte bcrypt input ceiling hold regardless of policy. In
production a service with the database mechanism still in the password chain and
no policy configured logs one warning at startup.

`AUTHWARE_SESSION_KEY` is root authority. Production refuses to boot without it.
The session cookie is named from the environment prefix (`session` with the default
prefix), is `Secure` unless debug is on, and is `SameSite=Lax`. So are the other two
cookies: CSRF is `<prefix>_csrf_token` (read `Service.CSRFName()`; the *form field*
stays `csrf_token`), and the flash cookie is the session cookie's name plus `_flash`.
Never hard-code a cookie name: two applications on one host share a cookie jar
regardless of port.

A flash is taken on the next render, whether or not the page prints it. A theme
that does not render `flash` loses every message without an error.
`themetest.Check` renders the base layout with a flash of each kind and fails a
theme that drops it, prints it unescaped, or renders every kind the same.

CSRF is skipped only for a request carrying a *verified* `Authorization` header.
CSRF failure is 403, missing identity is 401. Login and logout handlers are
POST-only, fail with one indistinguishable message, and `?next=` must pass through
`auth.SafeNext`.

Models must be registered before the database opens: `WithComponent`,
`RegisterComponent`, or `auth.Service.Models()`. `App.InstallAuth` runs after
`New` and before routes; guards resolve the service per request, which is why that
ordering is not a bug.

Blob serving is inline-by-allowlist, not deny-by-list: `ServeHandler` sends
`Content-Disposition: attachment` unless the object's sniffed type is on the inline
list, and `X-Content-Type-Options: nosniff` on every response. `image/svg+xml` is
kept off the default list on purpose — it is a scripting container wearing an image's
MIME type. The serve path answers 404, never 400, for a malformed key: a 400 would
make the endpoint an oracle for the key grammar. The framework's global request-body
limit sits in front of `PutHandler`, and `WithMaxFileBytes` bounds each file, not the
request. Raise the limit for the upload route alone with
`WithRouteBodyLimit(method, path, n)`, never globally with `WithMaxBodyBytes`: the
CSRF check reads form bodies before authentication, so a global raise applies to
anonymous requests too. The route limit is matched on the **exact** path before
routing, so a route with URL parameters (`/media/{id}/upload`) cannot have one. The
CSRF check finds a multipart token by reading parts until it reaches the token field,
and refuses the request if a file part comes first: `{{ csrfInput }}` goes before file
inputs.

## Don'ts

- Don't hand-edit a theme's vendored assets. The framework has none left (the
  builtin theme's stylesheet is hand-written source); third-party themes commit
  their bundles in their own repositories, and those are changed there.
- Don't add a new mechanism interface shaped like authware's but named
  differently. That divergence is what the aliases removed; don't reintroduce it.
- Don't push to a remote or cut a tag without being asked.
- Don't read all of `DESIGN.md` to answer an API question: `go doc` is generated
  from the source and cannot be stale.

## Verification expectations

An API claim in a doc comment must compile. Prose in a doc comment is the only kind
of documentation that can quietly become false; the `Example` functions in each
package's `example_test.go` are the form that cannot, because `go test` runs the ones
with an `// Output:` comment and compiles the rest. `go doc` does not render
examples, so open those files to see a call shape the build has checked. Change a
public signature and the example that shows it belongs in the same commit.

For authware interop specifically, verify by compiling out of tree against the
published backend rather than trusting any prose, including this file.
