package adminui_test

import (
	"context"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/the-maldridge/webapp"
	"github.com/the-maldridge/webapp/adminui"
	"github.com/the-maldridge/webapp/auth"
	"github.com/the-maldridge/webapp/db"
	"github.com/the-maldridge/webapp/webapptest"
)

func sessionAdminApp(t *testing.T) *webapptest.App {
	t.Helper()

	a := webapptest.NewApp(t, webapp.WithModule(adminui.Info))
	a.InstallAuth(auth.WithServerSessions())
	signInRoot(t, a)
	return a
}

// elsewhere records a session, as a sign-in on another device would, and
// returns a report of whether it is still live.
func elsewhere(t *testing.T, a *webapptest.App, identity string) func() bool {
	t.Helper()

	id, err := a.Auth.IssueSession(context.Background(), httptest.NewRecorder(), auth.User{Identity: identity})
	if err != nil {
		t.Fatal(err)
	}
	return func() bool {
		row, err := db.G[auth.ServerSession](a.DB).Where("id = ?", id).First(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return row.RevokedAt == nil
	}
}

func disabled(t *testing.T, a *webapptest.App, identity string) bool {
	t.Helper()

	account, err := a.Auth.Account(context.Background(), identity)
	if err != nil {
		t.Fatal(err)
	}
	return account.Disabled
}

func TestDisableIsConfirmedAndEndsSessions(t *testing.T) {
	a := sessionAdminApp(t)
	a.Account("ada", rootPassword)
	live := elsewhere(t, a, "ada")
	form := url.Values{"identity": {"Ada"}}

	body := webapptest.Body(t, a.PostFormValues("/ui/admin/user/disable", form))
	if !strings.Contains(body, "Disable ada") || disabled(t, a, "ada") || !live() {
		t.Fatalf("disabling did not stop to be confirmed:\n%s", body)
	}

	form.Set("confirm", "yes")
	a.PostFormValues("/ui/admin/user/disable", form)
	if !disabled(t, a, "ada") || live() {
		t.Fatalf("disabled = %v, session live = %v", disabled(t, a, "ada"), live())
	}
	if body := webapptest.Body(t, a.Get("/ui/admin/user?identity=ada")); !strings.Contains(body, "This account is disabled") {
		t.Error("the page does not say the account is disabled")
	}

	a.PostFormValues("/ui/admin/user/enable", url.Values{"identity": {"ada"}})
	if disabled(t, a, "ada") {
		t.Error("enabling left the account disabled")
	}
}

func TestOperatorCannotDisableThemselves(t *testing.T) {
	a := sessionAdminApp(t)
	a.PostFormValues("/ui/admin/user/disable", url.Values{"identity": {"ROOT"}, "confirm": {"yes"}})
	if disabled(t, a, "root") {
		t.Error("the operator disabled their own account")
	}
}

func TestSignOutEverywhereIsConfirmedAndSparesOthers(t *testing.T) {
	a := sessionAdminApp(t)
	// Someone with no account at all, as after single sign-on.
	first, second, other := elsewhere(t, a, "0190-sso"), elsewhere(t, a, "0190-sso"), elsewhere(t, a, "bystander")
	form := url.Values{"identity": {"0190-sso"}}

	a.PostFormValues("/ui/admin/user/signout", form)
	if !first() || !second() {
		t.Fatal("signed out without confirmation")
	}
	form.Set("confirm", "yes")
	a.PostFormValues("/ui/admin/user/signout", form)
	if first() || second() || !other() {
		t.Errorf("sessions live: %v, %v, bystander %v", first(), second(), other())
	}
}

func TestOnlyWhatCanWorkIsOffered(t *testing.T) {
	a := newAdminApp(t)
	signInRoot(t, a)
	body := webapptest.Body(t, a.Get("/ui/admin/user?identity=root"))
	if strings.Contains(body, "/ui/admin/user/signout") {
		t.Error("sign-out is offered without server-side sessions")
	}
	body = webapptest.Body(t, a.Get("/ui/admin/user?identity=nobody"))
	if strings.Contains(body, "/ui/admin/user/disable") {
		t.Error("disabling is offered for an identity with no account")
	}
}
