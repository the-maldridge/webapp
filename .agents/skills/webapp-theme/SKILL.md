---
name: webapp-theme
description: Use when authoring or changing a webapp theme, when a theme's templates or stylesheets need to work with the framework, or when a theme's own test suite needs themetest.Check.
---

# Author or change a webapp theme

A theme is the set of pages the framework renders itself: the base layout, the login
form, the navigation fragment, and the three error pages. `github.com/the-maldridge/
webapp-bulma` and `github.com/the-maldridge/webapp-pico` are real ones, each in its own
repository; read one before inventing a structure. Neither is reachable from the
framework's checkout except through a sibling clone.
`DESIGN.md` §5.2 explains every check construction runs.

## Procedure

1. Create a package whose `init` calls `webapp.RegisterTheme(webapp.ThemeInfo{...})`
   with `Name`, `FS`, `Static`, and `Required: webapp.RequiredTemplates()`. Templates
   and assets are `embed.FS` behind the `FS`/`Static` closures.
2. Use the six required template names, namespace-qualified, exactly as
   `webapp.RequiredTemplates()` lists them. A bare name resolves to whichever mounted
   root has it first, which is how a theme can pass a compile check while the
   framework still cannot render its own failures.
3. Declare every block the framework and application pages fill. On the base layout:
   `title`, `head`, `bodyclass`, `header`, `content`, `footer`. On the error skeleton:
   `detail`. Pongo2 drops a filled block whose parent never declared it, with no error
   at parse or render time, so a skeleton missing `detail` renders three error pages
   with the reason for the failure removed.
4. Link the stylesheet so it resolves under `/static/core`, and commit the file.
   Construction reads the layout and refuses a theme whose links do not resolve, and
   an application importing the theme cannot produce what the theme did not ship,
   because `go generate` runs only in the module that owns the package.
5. Prefix any template filter name the theme registers. Pongo2's filter registry is
   one process-global map, so an unprefixed name can collide with one another package
   claimed first and the loser finds out at startup.
6. Do not lose anything in the login form: the CSRF field, the password never
   repopulated, and the single failure message that does not reveal which half of the
   credentials was wrong.
7. Render the flash in the base layout:
   `{% if flash %}…{{ flash.Message }}…{% endif %}`, styled by `flash.Kind`
   (`info`, `success`, `warning`, `error`), with `role="status"`. The framework takes
   the flash on the next render whether or not the page prints it, so a theme without
   this silently loses every message an application sets with `App.Flash`.
   `theme/builtin/p2/base.p2` has the minimal form.
8. Draw the login heading from `loginTitle` rather than hard-coding "Sign in". It
   arrives as plain data with `Kind` (`text`, `image`, or `none`), `Text`, `Src`,
   `Alt`, `Width`, and `Height`; `theme/builtin/p2/login.p2` has the three-branch
   form. A theme that never mentions it keeps rendering its own words, which is
   allowed and not invisible: construction warns once when an application
   configured a graphic or asked for no heading and the active theme never reads
   the variable. Do not remove the `h1` for the `none` case, clip it: the heading
   is what names the page that is demanding a password.

## Replacing a module's pages

A theme may also supply its own copy of a module's template through
`ThemeInfo.Overrides`, a tree laid out `<namespace>/<file>`, such as
`adminui/users.p2`. Files it leaves out come from the module, and an
application's `webapp.WithTemplateOverrides` wins over both. A theme that replaces
`adminui` pages calls `adminuitest.Check(t, name)` from its tests, which fails if
a copy has lost a form, a field, or a link that the original has.

## Verify

Call `themetest.Check(t, name, tree, static, required)` from the theme's own test
package. It runs every rule construction applies, with no application built. It is
the only automated check a theme has: the framework cannot see a theme until it is
imported, and by then startup has already decided. It checks templates, blocks,
links, and `flash`, rendering the base layout once per kind. It does not check other
template variables (`siteTitle`, `loginTitle`, `navElements`, `user`, `csrfInput`), so
confirm by eye that a real page shows them.

Then check by eye that an application page extending `@core/base.p2` picks the theme
up without editing anything, since that is the contract the namespace exists to make
work.
