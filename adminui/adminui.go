// Package adminui is a web application module that makes the framework's
// authorization data editable from a browser.
//
// It exists because the data behind "who may do what" is otherwise only
// reachable with a database client. Group memberships, the group-to-permission
// implications that let a colon-free group satisfy a MODULE:GRANT, and the
// bearer tokens that automation presents all live in tables the auth package
// owns, and an operator who cannot see them cannot audit them. A deployment
// that has to ask a developer to run SQL to add a colleague has effectively no
// access control, because the record of who has access lives in someone's
// shell history.
//
// Everything here is gated on CORE:ADMIN, and deliberately so. The module can
// grant itself anything by adding a membership, so a narrower gate would be
// theatre: a MODULE:ADMIN holder who could open this screen could add
// CORE:ADMIN to their own account and the gate would have protected nothing.
// The permission the screen needs is therefore the permission whose holders it
// trusts absolutely.
//
// The module owns no tables. It reads and writes the auth package's schema
// through the auth service, which is where identity normalization, validation,
// and the deliberate vagueness of error codes live, so this package cannot
// grow a second, weaker path to the same rows.
package adminui

import (
	"embed"
	"errors"
	"io/fs"
	"net/http"

	"github.com/the-maldridge/webapp"
	"github.com/the-maldridge/webapp/auth"
)

//go:embed p2
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// Namespace is where this module's templates and assets are mounted. It is
// exported so an application can name the namespace when it wants to override a
// view rather than fork the module.
const Namespace = "adminui"

// Info describes the module for webapp.WithModule.
//
// It is a value rather than a webapp.Register call in init because the
// application decides to link this in, and an opt-in screen for the most
// powerful role in the deployment should be visible in the application's own
// source as the choice it is.
var Info = webapp.ModuleInfo{
	Name: Namespace,

	// No Permissions are declared: CORE:ADMIN belongs to the framework's
	// auth package, and a module that claims a grant it does not own makes
	// App.Permissions lie about who can be asked to allow what.
	Factory: newModule,
}

// module is the module's value: routes, templates, assets, and navigation.
type module struct {
	app *webapp.App

	// log names this module on every line it emits. It is the narrow slice
	// of the framework's module logger this package uses, declared as an
	// interface so the module holds no concrete framework type it did not
	// need.
	log moduleLog
}

// errNoAuth is reported when a request arrives before the application has an
// authentication service. It should be unreachable, and is reported as a
// server fault rather than pretending the caller lacks a permission they were
// just granted.
var errNoAuth = errors.New("adminui: the application has no authentication service")

// moduleLog is what this package asks of a logger, and nothing more.
type moduleLog interface {
	Warn(msg string, args ...any)
	Error(msg string, args ...any)
}

var (
	_ webapp.RouteContributor = (*module)(nil)
	_ webapp.Templater        = (*module)(nil)
	_ webapp.Staticer         = (*module)(nil)
	_ webapp.Navigator        = (*module)(nil)
)

func newModule(s *webapp.Scope) (any, error) {
	return &module{app: s.App(), log: s.Log()}, nil
}

// auth returns the application's auth service.
//
// It is resolved per request rather than captured at construction because
// module factories run during webapp.New, and the auth service cannot exist
// that early: InstallAuth needs the application's database handle, which is
// only finished once every component has been installed. A module that asks
// for the service in its factory is guaranteed to receive nil.
func (m *module) auth() *auth.Service { return m.app.AuthService() }

// gated wraps a handler in the CORE:ADMIN guard and hands it the auth service.
//
// The guard runs on the sub-router each route was declared on, so the wrapper
// composes with whatever the enclosing route group already requires instead of
// re-deciding authorization policy of its own.
func (m *module) gated(r webapp.Router, h func(http.ResponseWriter, *http.Request, *auth.Service)) http.HandlerFunc {
	return r.Guard(auth.CoreAdmin(), func(w http.ResponseWriter, req *http.Request) {
		svc := m.auth()
		if svc == nil {
			m.app.Fail(w, req, http.StatusServiceUnavailable, errNoAuth)
			return
		}
		h(w, req, svc)
	})
}

// Routes registers the screens and the JSON API.
//
// Both halves of every route are stated: the guard, and the method. The UI
// takes POSTs only for the writes and returns a redirect, so a reload does not
// repeat a grant, and the API mirrors it rather than inventing a second set of
// semantics an operator would have to hold both versions of in their head.
func (m *module) Routes(r webapp.Router) {
	r.Route("/ui/admin", func(r webapp.Router) {
		r.Get("/", m.gated(r, m.uiUsers))
		r.Get("/users", m.gated(r, m.uiUsers))
		r.Get("/user", m.gated(r, m.uiUser))
		r.Post("/user/permissions", m.gated(r, m.uiSaveUser))
		r.Post("/user/disable", m.gated(r, m.uiDisableUser))
		r.Post("/user/enable", m.gated(r, m.uiEnableUser))
		r.Post("/user/signout", m.gated(r, m.uiSignOutUser))
		r.Get("/groups", m.gated(r, m.uiGroups))
		r.Get("/group", m.gated(r, m.uiGroup))
		r.Post("/group/permissions", m.gated(r, m.uiSaveGroup))

		r.Post("/principal", m.gated(r, m.uiCreatePrincipal))
		r.Post("/membership/add", m.gated(r, m.uiAddMembership))
		r.Post("/membership/remove", m.gated(r, m.uiRemoveMembership))
		r.Post("/implication/add", m.gated(r, m.uiAddImplication))
		r.Post("/implication/remove", m.gated(r, m.uiRemoveImplication))
		r.Post("/token", m.gated(r, m.uiIssueToken))
		r.Post("/token/revoke", m.gated(r, m.uiRevokeToken))
	})

	r.Route("/api/admin", func(r webapp.Router) {
		r.Get("/grants", m.gated(r, m.apiListGrants))
		r.Post("/grants", m.gated(r, m.apiGrant))
		r.Delete("/grants", m.gated(r, m.apiRevoke))

		r.Get("/implications", m.gated(r, m.apiListImplications))
		r.Post("/implications", m.gated(r, m.apiAddImplication))
		r.Delete("/implications", m.gated(r, m.apiRemoveImplication))

		r.Get("/tokens", m.gated(r, m.apiListTokens))
		r.Post("/tokens", m.gated(r, m.apiIssueToken))
		r.Delete("/tokens/{id}", m.gated(r, m.apiRevokeToken))
	})
}

// Templates mounts this module's views under its own namespace.
func (m *module) Templates() (string, fs.FS) {
	// fs.Sub cannot fail for a path go:embed proved present at build time.
	sub, _ := fs.Sub(templateFS, "p2")
	return Namespace, sub
}

// Static mounts this module's stylesheet at /static/adminui/, which is what
// lets it look acceptable under a theme it has never heard of without owning a
// name in somebody else's stylesheet.
func (m *module) Static() (string, fs.FS) {
	sub, _ := fs.Sub(staticFS, "static")
	return Namespace, sub
}

// Nav places the module in the administration band. The permission is the same
// one the router applies, which is the only reason a visible link and a
// refused destination cannot disagree.
func (m *module) Nav() []webapp.NavItem {
	return []webapp.NavItem{
		{
			Weight: 95,
			Label:  "Access control",
			Href:   "/ui/admin/",
			Perm:   auth.CoreAdmin(),
			Children: []webapp.NavItem{
				{Weight: 1, Label: "Users", Href: "/ui/admin/users", Perm: auth.CoreAdmin()},
				{Weight: 2, Label: "Groups", Href: "/ui/admin/groups", Perm: auth.CoreAdmin()},
			},
		},
	}
}
