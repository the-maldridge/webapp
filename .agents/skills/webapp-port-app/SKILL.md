---
name: webapp-port-app
description: Use when moving an existing Go application onto the webapp framework, or when converting handlers, routing, configuration, or authentication from net/http or authware to webapp.
---

# Port an application onto webapp

Read `MIGRATING.md` first: it has both migrations (from `net/http`, from
`authware`) written out, including the cookie-name trap that logs every user out
once. Then `AGENTS.md` for the invariants. Do not infer the API from `DESIGN.md`.

## Procedure

1. Decide the environment prefix. It names the config keys and the session cookie,
   and changing it later forces a re-login for everyone.
2. Replace server construction with `webapp.New(...)`, then `defer a.Close()`.
   Nothing in the framework exits the process; `main` keeps that decision.
3. Move models into options (`WithComponent`, `db.WithAutoMigrate`). They must be
   known before the database opens, so registering them after `New` is too late.
4. Install authentication after construction and before routes:
   `auth.New(a.DB, ...)` then `a.InstallAuth(svc)`.
5. Convert handlers route by route. Prefer the error-returning forms (`GetErr`,
   `PostErr`, `MethodErr`); a returned error reaches the one responder that sets a
   real status and logs a correlation ID.
6. Replace hand-written error blocks with `a.Fail` and, for refused input,
   `*webapp.Rejected` so the form comes back filled in.
7. Replace discarded parse calls (`chi.URLParam` + `strconv`, `r.FormValue`) with
   the typed helpers in `go doc github.com/the-maldridge/webapp`, and handle the
   error they return.
8. Render through `a.View` so the theme's layout, the current user, the CSRF field,
   and any pending flash arrive without each handler remembering them. Replace
   hand-rolled "saved" query parameters or session notices with `a.Flash` before the
   `303`.
9. If the application accepts uploads or other large bodies, set
   `webapp.WithRouteBodyLimit(method, path, n)` for those routes. The default limit
   is small and applies before routing. Without the option, uploads that worked
   under `net/http` now fail with 413. Don't raise `WithMaxBodyBytes` globally to fix
   it. Multipart forms must put `{{ csrfInput }}` before file inputs.
10. Find every place that reads a cookie by literal name (`session`, `csrf_token`).
    Under a non-default prefix both are renamed; use `Service.CSRFName()` and
    `auth.CSRF(r)` instead.

## Verify

Run vet and the tests across every module of the application, not just its root.
In this repository that means `make vet` and `make test`, which cover the root,
`examples/`, `blob/s3/`, and `oidc/`. Then check the things a compile cannot catch: that a guarded route still
returns 401 anonymous and 403 forbidden, that a POST without a CSRF token is
refused, and that a login failure does not reveal which half of the credentials was
wrong. `webapptest` drives all of that through the real middleware.

`go doc github.com/the-maldridge/webapp/webapptest` is the harness; `testas` is for
handlers tested alone and deliberately cannot satisfy a guard.
