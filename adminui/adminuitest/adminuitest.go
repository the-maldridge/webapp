// Package adminuitest checks a theme's replacements for adminui's templates.
//
// A theme that overrides a page owns a copy of it, and the copy goes stale in
// silence: a field added to the module's page is simply absent from the
// theme's. Check renders every page both ways and compares what a browser can
// do with them.
package adminuitest

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-maldridge/authware"

	"github.com/the-maldridge/webapp"
	"github.com/the-maldridge/webapp/adminui"
	"github.com/the-maldridge/webapp/auth"
	"github.com/the-maldridge/webapp/webapptest"
)

const password = "correct-horse-battery-staple"

// Check renders every adminui page under the named theme and under the builtin
// one, and fails where the theme's page lacks a form, control, link, or fact the
// default page has, or has one the default does not. The theme's package has to
// be imported by the test, as for any application.
func Check(t *testing.T, theme string) {
	t.Helper()

	want, got := render(t, webapp.BuiltinThemeName), render(t, theme)
	for _, page := range want {
		i := slices.IndexFunc(got, func(p rendered) bool { return p.name == page.name })
		for _, item := range missing(page.items, got[i].items) {
			t.Errorf("%s: theme %q is missing %s", page.name, theme, item)
		}
		for _, item := range missing(got[i].items, page.items) {
			t.Errorf("%s: theme %q adds %s, which the default page does not have", page.name, theme, item)
		}
	}
}

// missing returns the members of want that got lacks, counting repeats.
func missing(want, got []string) []string {
	have := map[string]int{}
	for _, item := range got {
		have[item]++
	}
	var out []string
	for _, item := range want {
		if have[item] == 0 {
			out = append(out, item)
			continue
		}
		have[item]--
	}
	return out
}

type rendered struct {
	name  string
	items []string
}

// directory is a backend that knows one identity, and cannot be asked about
// another, so that the pages show both of the states only a backend produces.
type directory struct{}

func (directory) Name() string { return "directory" }

func (directory) AuthUserPassword(context.Context, string, string) error {
	return auth.ErrUnknownAccount
}

func (directory) UserGroups(_ context.Context, identity string) (map[string]struct{}, error) {
	switch identity {
	case "ada":
		return map[string]struct{}{"FROMFILE": {}}, nil
	case "grace":
		return nil, io.ErrUnexpectedEOF
	}
	return nil, nil
}

func (directory) ListGroups(context.Context, authware.ListQuery) ([]string, bool, error) {
	return []string{"fromfile", "two words", "bad\tname", "staff"}, true, nil
}

func (directory) ListUsers(context.Context, authware.ListQuery) ([]string, bool, error) {
	return []string{"ada", "linus"}, true, nil
}

// opaque is a backend that cannot list anything.
type opaque struct{}

func (opaque) Name() string { return "opaque" }

func (opaque) AuthUserPassword(context.Context, string, string) error {
	return auth.ErrUnknownAccount
}

func (opaque) UserGroups(context.Context, string) (map[string]struct{}, error) {
	return nil, nil
}

// unlistable is a backend whose listings cannot be read.
type unlistable struct{ directory }

func (unlistable) Name() string { return "unlistable" }

func (unlistable) UserGroups(context.Context, string) (map[string]struct{}, error) {
	return nil, nil
}

func (unlistable) ListGroups(context.Context, authware.ListQuery) ([]string, bool, error) {
	return nil, false, io.ErrUnexpectedEOF
}

func (unlistable) ListUsers(context.Context, authware.ListQuery) ([]string, bool, error) {
	return nil, false, io.ErrUnexpectedEOF
}

func render(t *testing.T, theme string) []rendered {
	t.Helper()

	probe := webapp.ModuleInfo{
		Name:        "probe",
		Factory:     func(*webapp.Scope) (any, error) { return struct{}{}, nil },
		Permissions: []auth.Perm{auth.P("probe", "read"), auth.P("probe", "write")},
	}
	a := webapptest.NewApp(t, webapp.WithModule(adminui.Info), webapp.WithModule(probe), webapp.WithTheme(theme))
	a.InstallAuth(auth.WithMechanism(directory{}), auth.WithMechanism(unlistable{}), auth.WithMechanism(opaque{}), auth.WithServerSessions())

	ctx := context.Background()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("adminuitest: %v", err)
		}
	}
	a.Account("root", password, auth.CoreAdmin().String())
	a.Account("ada", password, "staff", "probe:read", "legacy:thing")
	a.Account("grace", password)
	a.Account("gone", password)
	check(a.Auth.SetDisabled(ctx, "gone", true))
	_, err := a.Auth.NewPrincipal(ctx, "robot")
	check(err)
	// Names: one for an account, and one for a person known only from single
	// sign-on, who has no account at all.
	check(a.Auth.SetDisplayName(ctx, "ada", "database", "Countess Lovelace"))
	check(a.Auth.SetDisplayName(ctx, "0190-sso", auth.MechanismOIDC, "Grace Brewster"))
	check(a.Auth.GrantGroupPermission(ctx, "staff", "probe:write"))
	check(a.Auth.GrantGroupPermission(ctx, "staff", "old:grant"))
	_, err = a.Auth.NewToken(ctx, "ada", "ci", time.Hour)
	check(err)
	a.SignIn("root", auth.CoreAdmin().String())

	var pages []rendered
	add := func(name string, resp *http.Response) {
		t.Helper()
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		check(err)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("adminuitest: %s under theme %q = %d", name, theme, resp.StatusCode)
		}
		pages = append(pages, rendered{name, contents(string(body))})
	}
	for _, path := range []string{
		"/ui/admin/users", "/ui/admin/user?identity=ada", "/ui/admin/user?identity=grace",
		"/ui/admin/user?identity=nobody", "/ui/admin/user?identity=gone", "/ui/admin/user?identity=0190-sso", "/ui/admin/groups", "/ui/admin/group?name=staff",
	} {
		add(path, a.Get(path))
	}
	add("confirmation", a.PostFormValues("/ui/admin/membership/remove",
		url.Values{"identity": {"ada"}, "group": {"staff"}}))
	add("new token", a.PostFormValues("/ui/admin/token",
		url.Values{"identity": {"ada"}, "name": {"deploy"}, "expires_days": {"30"}}))
	return pages
}

var (
	formRE  = regexp.MustCompile(`(?is)<form\b[^>]*>.*?</form>`)
	tagRE   = regexp.MustCompile(`(?is)<(form|input|select|option|button|a)\b([^>]*)>`)
	attrRE  = regexp.MustCompile(`(?is)([a-z-]+)(?:\s*=\s*"([^"]*)")?`)
	markup  = regexp.MustCompile(`(?s)<[^>]*>`)
	varying = regexp.MustCompile(`\([A-Za-z0-9_-]{8,}\)$`) // a token's prefix
)

// facts are the things a page tells the reader that no control carries.
var facts = []string{
	"via STAFF", "FROMFILE", "LEGACY:THING", "Could not read groups", "Copy it now",
	"Remove STAFF", "nobody", "TWO WORDS", "cannot be given permissions",
	"more groups than are shown",
	"linus", "Could not read users", "more users than are shown", "cannot list its",
	"database, directory", "Tokens only", "account disabled",
	"This account is disabled",
	"Countess Lovelace", "Grace Brewster", "0190-sso",
}

// contents reduces a page to what a browser can do with it: each form's
// controls, the module's links, and the facts above. Classes, order, and
// structure are the theme's business.
func contents(page string) []string {
	var items []string
	forms := formRE.FindAllString(page, -1)
	for _, form := range forms {
		action, controls := "", []string{}
		for _, tag := range tagRE.FindAllStringSubmatch(form, -1) {
			name, attrs := strings.ToLower(tag[1]), map[string]string{}
			for _, m := range attrRE.FindAllStringSubmatch(tag[2], -1) {
				attrs[strings.ToLower(m[1])] = m[2]
			}
			if name == "form" {
				action = strings.ToUpper(attrs["method"]) + " " + attrs["action"]
				continue
			}
			control := name
			for _, key := range []string{"type", "name", "value", "href", "checked", "disabled", "required", "selected"} {
				value, ok := attrs[key]
				if !ok {
					continue
				}
				switch attrs["name"] {
				case "csrf_token", "id":
					value = ""
				case "label":
					value = varying.ReplaceAllString(value, "")
				}
				control += " " + key + "=" + value
			}
			controls = append(controls, control)
		}
		// The site's own forms, such as sign-out, are the theme's.
		if !strings.Contains(action, "/ui/admin") {
			continue
		}
		slices.Sort(controls)
		items = append(items, "form "+action+" ["+strings.Join(controls, "; ")+"]")
	}
	for _, tag := range tagRE.FindAllStringSubmatch(formRE.ReplaceAllString(page, ""), -1) {
		for _, m := range attrRE.FindAllStringSubmatch(tag[2], -1) {
			// Navigation entries are the theme's too; these are the pages'
			// own links, which name something.
			if m[1] == "href" && strings.HasPrefix(m[2], "/ui/admin/") && strings.Contains(m[2], "?") {
				items = append(items, "link "+m[2])
			}
		}
	}
	text := strings.Join(strings.Fields(markup.ReplaceAllString(page, " ")), " ")
	for _, fact := range facts {
		if strings.Contains(text, fact) {
			items = append(items, "text "+fact)
		}
	}
	return items
}
