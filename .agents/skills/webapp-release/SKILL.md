---
name: webapp-release
description: Use when cutting a release of the webapp framework, when tagging a version of webapp, blob/s3, oidc, or a theme, when updating CHANGELOG.md for a release, when re-pinning the example module or a theme after a tag, or when writing GitHub releases for those tags.
---

# Cut a release of webapp

A release is up to five tags in three repositories, plus the example module's re-pin:

| Module | Repository | Tag form |
|---|---|---|
| `github.com/the-maldridge/webapp` | this one | `v<version>` |
| `github.com/the-maldridge/webapp/blob/s3` | this one, nested module | `blob/s3/v<version>` |
| `github.com/the-maldridge/webapp/oidc` | this one, nested module | `oidc/v<version>` |
| `github.com/the-maldridge/webapp-bulma` | its own (sibling clone `../webapp-bulma`) | `v<version>` |
| `github.com/the-maldridge/webapp-pico` | its own (sibling clone `../webapp-pico`) | `v<version>` |
| `github.com/the-maldridge/webapp/examples` | this one | never tagged; re-pinned last |

It is alpha software: until `v1.0.0` a breaking change may ship under any position of
`[major].[minor].[patch]`. **Take every number from the person asking**, and do not derive
one from semantic versioning. Ask for all of them in one question at the start: the root,
each theme that will be re-tagged, `blob/s3` (its first tag was `blob/s3/v0.0.1`,
versioned independently of the root), and `oidc` (likewise independent). Give the last published tag of each so they can choose.
State every number you cut in the report.

Tagging, pushing, and publishing GitHub releases are each done only when asked. "Cut the
release" covers tagging the root. The nested modules and themes cannot be re-pinned until the
root tag is *pushed*, so stop there and ask unless pushing was already authorized.

## 1. Before the root tag

1. **Green across all four modules, and tidy:**
   ```bash
   make all && make tidy && git status --short
   for m in . examples blob/s3 oidc; do (cd $m && GOWORK=off go mod tidy -diff) || echo "untidy: $m"; done
   ```
   `make all` is fmt, vet, build, and test over the root, `examples/`, `blob/s3/`, and `oidc/`. A tidy
   that changes a `go.sum` is a finding to commit before tagging. `go.work` can hide it, which
   is why the second line turns the workspace off.

2. **The changelog covers what shipped.** Writing the changelog is not a step at release
   time, so it drifts. Expect the `## Unreleased` section to be missing entries. List the
   commits that never touched it:
   ```bash
   prev=$(git describe --tags --abbrev=0 --match 'v*')
   for c in $(git rev-list --reverse $prev..HEAD); do
     git show --name-only --format= $c | grep -qx CHANGELOG.md || git log -1 --format='%h %s' $c
   done
   ```
   Pins, tidies, and doc-only commits need no entry. Every feature, behavior change, and
   fix does. Read the diff of each, not just its subject line.

3. **Breaking is about behavior, not only signatures.** Mark **Breaking** anything a
   deployment or a caller would notice after upgrading, even when nothing fails to compile:
   - a renamed cookie, header, or config key (CSRF cookie gaining the env prefix);
   - something refused that used to be accepted (disabled accounts losing their tokens);
   - a test helper that got stricter (a new `themetest.Check` rule fails theme suites that
     passed before). Say who it breaks: "Breaking (for theme test suites)".

   Give old and new forms in a table, and say what to do about it, so a consumer can
   upgrade from the changelog alone. `MIGRATING.md` covers moving onto webapp from
   `net/http` or `authware`, not upgrading between versions. A version-to-version break
   belongs in the changelog, not there.

4. **New public surface has an `Example`.** Examples are compiled by `go test`; prose isn't.
   List the exported declarations added since the last tag, then check each one against
   `func Example…` in that package's `example_test.go`:
   ```bash
   git diff $prev..HEAD -- '*.go' ':!*_test.go' ':!examples/**' \
     | grep -E '^\+(func (\(([a-z]+ )?\*?[A-Z][^)]*\) )?[A-Z][A-Za-z0-9]*\(|type [A-Z][A-Za-z0-9]* )'
   ```
   Also update any comment that lists a closed set the release extended. For example, the
   module capability list in `example_test.go` was missing `Stopper` when it shipped.

5. **Every identifier the new changelog section names still exists:** run
   `go doc <pkg> <Name>` for each one in backticks. Pass `./auth` and the symbol as two
   arguments; splitting `./auth.Flash` on the dot gives false misses.

6. **Agent docs are current.** `AGENTS.md` and `.agents/skills/*/SKILL.md` describe the
   module set, cookie names, capability lists, and the theme contract. A release that
   changes any of those makes them stale, and nothing tests them. Check them for claims the
   release falsified.

7. **Dependencies resolve to tags:**
   ```bash
   grep -nE 'v[0-9]+\.[0-9]+\.[0-9]+-0\.' go.mod examples/go.mod blob/s3/go.mod oidc/go.mod   # pseudo-versions
   grep -n '^replace' go.mod examples/go.mod blob/s3/go.mod oidc/go.mod           # dev redirects
   ```
   A *direct* dependency on a pseudo-version means the public API names an untagged commit
   of someone else's repository: get it tagged and `go get <dep>@<tag>` first. An
   *indirect* one inherited unchanged from the previous release, pinned by an upstream
   (e.g. `jackc/pgservicefile` through pgx), is not ours to fix. Note it and go on.
   The `replace` in `examples/`, `oidc/`, and `blob/s3/` (and `blob/s3`'s placeholder `v0.0.0`
   require) is expected here; it is removed in section 3.

8. **Themes pass against the framework you are about to tag.** With the workspace pointing
   the sibling clones at this checkout, run each theme's suite:
   ```bash
   for d in ../webapp-bulma ../webapp-pico; do (cd $d && CGO_ENABLED=1 go test -count=1 ./...); done
   ```
   A new `themetest` rule or template variable fails here, before the tag, instead of
   after the theme re-pins. If a theme fails, fix and commit it in its own repository now.

9. `LICENSE` exists at the root. A module published without one is "all rights reserved".

## 2. Tag and push the root

1. Move `## Unreleased` into `## v<version> - <date>`, leave a fresh empty
   `## Unreleased` above it, and if `blob/s3` or `oidc` is in this release say in its entry
   that it is tagged separately. Commit as `Release v<version>`.
2. `git tag -a v<version> -m "webapp v<version>"`. Use annotated tags only; they carry the
   date and the tagger.
3. Before pushing, `git log --oneline origin/master..master`. The remote can be well
   behind (v0.0.3 pushed 16 commits), and the person should hear what a push publishes.
   Then `git push origin master v<version>`.
4. Confirm the proxy serves it, from outside the workspace:
   ```bash
   (cd /tmp && GOWORK=off go list -m -json github.com/the-maldridge/webapp@v<version>)
   ```

## 3. Re-pin and tag, in this order

Everything below runs with `GOWORK=off`, which forces resolution through the proxy. Under
the workspace every check passes against the local checkout and proves nothing.

1. **Each theme**, in its own repository:
   ```bash
   git log --oneline origin/master..HEAD        # tell the person: pushing publishes all of it
   GOWORK=off go get github.com/the-maldridge/webapp@v<version> && GOWORK=off go mod tidy
   GOWORK=off go vet ./... && GOWORK=off CGO_ENABLED=1 go test -count=1 ./...
   ```
   Commit as `Pin webapp v<version>`, `git tag -a v<theme-version> -m "webapp-bulma v<…>"`,
   push branch and tag. A theme can carry unpushed commits nobody in this session made.
   List them before pushing.

2. **`blob/s3`**. `go get` cannot upgrade from the placeholder `v0.0.0` (there is no such
   revision to resolve), so set the require directly:
   ```bash
   cd blob/s3
   go mod edit -dropreplace github.com/the-maldridge/webapp \
              -require=github.com/the-maldridge/webapp@v<version>
   GOWORK=off go mod tidy && GOWORK=off go vet ./... && GOWORK=off CGO_ENABLED=1 go test -count=1 ./...
   ```
   `-dropreplace` also removes the comment above the directive. Commit,
   `git tag -a blob/s3/v<s3-version> -m "webapp/blob/s3 v<s3-version>"`, push, and confirm with
   `go list -m` as above. After this, `blob/s3` builds against the published framework
   unless the workspace is present. A change that spans both needs the `replace` back until
   the next tag.

3. **`oidc`**, the same way. It requires a real version, but one that predates what it
   uses, so it does not build against the proxy until this step:
   ```bash
   cd oidc
   go mod edit -dropreplace github.com/the-maldridge/webapp \
              -require=github.com/the-maldridge/webapp@v<version>
   GOWORK=off go mod tidy && GOWORK=off go vet ./... && GOWORK=off CGO_ENABLED=1 go test -count=1 ./...
   ```
   Commit, `git tag -a oidc/v<oidc-version> -m "webapp/oidc v<oidc-version>"`, push, and
   confirm with `go list -m`.

4. **`examples`**, last, because it pins the framework, a theme, and `blob/s3` if it imports
   it:
   ```bash
   cd examples
   go mod edit -dropreplace github.com/the-maldridge/webapp
   GOWORK=off go get github.com/the-maldridge/webapp@v<version> github.com/the-maldridge/webapp-bulma@v<bulma-version>
   GOWORK=off go mod tidy
   ```
   Then from the root, `GOWORK=off make vet build test`, which covers all four modules
   against what was published. Commit and push; no tag.

**Drop every `replace` before `go get`.** With it in place `go get` writes the new version
into `go.mod` while the build keeps reading the checkout, so every check passes and none of
them tested the release.

## 4. GitHub releases (when asked)

One per tag, titled with the tag (`blob/s3 v0.0.1` for the nested module), all created with
`--verify-tag`:

- **Root**: the changelog section verbatim, under a short header that says it is alpha
  and links the companion releases. Pass `--latest`.
- **`blob/s3`**: what the module is, the `go get` line, the framework version it requires,
  and how to run its live-bucket tests. Pass `--latest=false`, or it takes the Latest badge
  from the root release in the same repository.
- **`oidc`**: the same as `blob/s3`, with what a provider has to be told. Pass
  `--latest=false`.
- **Themes** have no changelog. Write the notes from `git log <prev-tag>..<new-tag>` bodies,
  grouped as Added/Changed, and state the framework version they now require.

Link a nested tag as `releases/tag/blob/s3/v0.0.1`, the form `gh` returns, not
percent-encoded. Write the notes to files in the scratchpad and pass `--notes-file`. After
creating them, `gh release list` in each repository confirms which one holds Latest.

## Report

Name each tag cut and pushed. Say what each push published beyond the release commit. List
anything accepted rather than fixed (an inherited indirect pseudo-version), and anything
left for the person: an unchosen version number, an unpushed theme, an unwritten GitHub
release.
