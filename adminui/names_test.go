package adminui_test

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/the-maldridge/webapp"
	"github.com/the-maldridge/webapp/adminui"
	"github.com/the-maldridge/webapp/auth"
	"github.com/the-maldridge/webapp/webapptest"
)

// Someone who signs in by single sign-on has no account and an opaque identity.
// An administrator has to be able to find them, and by name.
func TestSingleSignOnPeopleAreListedByName(t *testing.T) {
	a := newAdminApp(t)
	ctx := context.Background()
	const sub, name = "0190b0c4-7a1e", "Grace <Hopper>"
	const escaped = "Grace &lt;Hopper&gt;"
	if err := a.Auth.SetDisplayName(ctx, sub, auth.MechanismOIDC, name); err != nil {
		t.Fatal(err)
	}
	if err := a.Auth.Grant(ctx, sub, "STAFF"); err != nil {
		t.Fatal(err)
	}
	signInRoot(t, a)

	for _, path := range []string{"/ui/admin/users", "/ui/admin/user?identity=" + sub, "/ui/admin/group?name=STAFF"} {
		body := webapptest.Body(t, a.Get(path))
		for _, want := range []string{escaped, sub} {
			if !strings.Contains(body, want) {
				t.Errorf("%s does not show %q", path, want)
			}
		}
	}

	body := webapptest.Body(t, a.PostFormValues("/ui/admin/membership/remove",
		url.Values{"identity": {sub}, "group": {"STAFF"}}))
	if !strings.Contains(body, escaped+" ("+sub+")") {
		t.Errorf("the confirmation does not name the person:\n%s", body)
	}
}

// People an application signs in itself have no account either.
func TestPeopleOfADeclaredSessionMechanismAreListed(t *testing.T) {
	a := webapptest.NewApp(t, webapp.WithModule(adminui.Info))
	a.InstallAuth(auth.WithSessionMechanism("local"))
	if err := a.Auth.SetDisplayName(context.Background(), "0190b0c4-local", "local", "Jean Bartik"); err != nil {
		t.Fatal(err)
	}
	signInRoot(t, a)

	body := webapptest.Body(t, a.Get("/ui/admin/users"))
	for _, want := range []string{"Jean Bartik", "0190b0c4-local", "local"} {
		if !strings.Contains(body, want) {
			t.Errorf("the user list does not show %q", want)
		}
	}
}
