---
name: webapp-release
description: Use when cutting a release of the webapp framework, when tagging a version, when updating CHANGELOG.md for a release, or when re-pinning the example module after a tag.
---

# Cut a release of webapp

The module is `github.com/the-maldridge/webapp`. It is alpha software: the version is
`[major].[minor].[patch]`, and until `v1.0.0` a breaking change may ship under any of
those three positions. Take the number from the person asking for the release instead of
deriving it from semantic versioning, and state the number you cut in the report. What a
release owes its callers whatever the number says is a `CHANGELOG.md` entry that marks
breaking changes and shows the old and new signatures.

Tagging and pushing are both things to do only when asked.

## Procedure

1. Confirm the tree is clean and green: `make all`, then `make tidy` and
   `git status`. This is fmt, vet, build, and test across all three modules (root,
   `examples/`, `blob/s3/`); a root-module `go test` is not sufficient, because
   `examples/` carries the integration tests. A tidy that changes a `go.sum` is a
   finding, not noise: commit it before tagging.
2. Confirm every dependency of every module resolves to a real tag:
   ```bash
   grep -E 'v[0-9]+\.[0-9]+\.[0-9]+-' go.mod examples/go.mod blob/s3/go.mod   # pseudo-versions
   grep -n '^replace' go.mod examples/go.mod blob/s3/go.mod                  # dev-only redirects
   ```
   During development `examples/` and `blob/s3/` both `replace` the framework with
   this checkout (and `blob/s3` requires the placeholder `v0.0.0`). That is expected
   *before* the root tag and is undone in step 8; it must not survive into a tag of
   either sub-module.
   A `+` suffix or a `-0.yyyymmdd...` pseudo-version means the framework is about to
   publish a public API that names an untagged commit of someone else's repository.
   Tag the dependency (or ask its maintainer to) and re-run `go get <dep>@<tag>`
   before tagging here. Neither the build nor `make all` notices this; only the proxy's
   version list does, so `go list -m -versions <dep>` is the check.
3. Confirm `LICENSE` exists at the repository root. A module published without one is
   "all rights reserved" to anyone who runs `go get`, and the build gives no warning.
4. Move everything under `## Unreleased` in `CHANGELOG.md` into a
   `## v<version> - <date>` section. Mark anything that breaks a caller as
   **Breaking**, and for a signature change include the old and new forms in a table:
   a consumer should be able to fix their code from the changelog alone. Add a short
   `### Added`, `### Changed`, or `### Fixed` for the rest, phrased as what changed for
   the person upgrading rather than which files moved.
5. Leave a fresh empty `## Unreleased` above it.
6. Commit the changelog and the release content.
7. Tag it annotated: `git tag -a v<version> -m "webapp v<version>"`. (`v0.0.1` is a
   lightweight tag; an annotated one carries the release date and who made it, which is
   the only provenance anyone has months later.)
8. Re-pin the sub-modules against the tag. None of this can happen before the tag
   exists, which is why it is a second commit; and the tag has to be pushed before
   the proxy can serve it, so this step waits for the person who pushes.
   - **Drop the `replace` first.** With it in place `go get` records the new version
     and the build keeps using the checkout, so every check below passes without
     proving anything.
   - `blob/s3`, released after the root:
     ```bash
     cd blob/s3 && go mod edit -dropreplace github.com/the-maldridge/webapp \
       && go get github.com/the-maldridge/webapp@v<version> && go mod tidy
     ```
     Its tag is path-prefixed: `git tag -a blob/s3/v<s3-version> -m "webapp/blob/s3 v<s3-version>"`.
   - `examples`, last, because it pins the framework, `blob/s3` if it uses it, and a
     theme:
     ```bash
     cd examples && go mod edit -dropreplace github.com/the-maldridge/webapp \
       && go get github.com/the-maldridge/webapp@v<version> && go mod tidy
     ```
   Confirm with `GOWORK=off make vet` and `GOWORK=off make test` that both compile
   against what was actually published.
9. Do not push. Report the tag and leave pushing to the person who asked.

## Checks that pay for themselves

- `go doc -all ./... ` for any exported name that appeared without an example, if the
  release adds public surface.
- Grep `CHANGELOG.md` for identifiers that no longer exist. A changelog naming a method
  that was renamed twice is worse than no changelog.
- If a change alters what a caller must write, `MIGRATING.md` gets a paragraph in the
  same release. It is the document a person hits when the changelog says "breaking".
- `GOWORK=off go vet ./...` inside `examples/`, which proves the example builds against
  the published framework rather than whatever the workspace happens to be pointing at,
  but only once its `replace` is gone. With the `replace` still there it proves nothing.
- If the release changes what a theme must render (a new template variable such as
  `flash`, a new block, a new required template), check that each theme renders it
  before announcing the feature. Missing support fails silently.

The themes are separate repositories with their own tags: `webapp-bulma` and
`webapp-pico`. Releasing this one releases neither. Order across repositories is: this
root tag; then each theme re-pinned to it and tagged; then `blob/s3`; then `examples`,
re-pinned to the new framework *and* the new theme tags. `examples/go.mod` pins a
theme version. Check whether that theme has untagged commits the example now needs
(`git -C ../webapp-bulma log $(git -C ../webapp-bulma describe --tags --abbrev=0)..HEAD`).
