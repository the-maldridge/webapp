package webapptest_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/the-maldridge/webapp/auth"
	"github.com/the-maldridge/webapp/webapptest"
)

// The whole chain: the framework's middleware, CSRF, a guard, and logout, with
// the cookie kept and presented again afterwards.
func TestSignedOutServerSessionCannotBeReplayed(t *testing.T) {
	a := webapptest.NewApp(t)
	svc := a.InstallAuth(auth.WithServerSessions())
	a.Handle("/private", a.RequireLogin()(http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })).ServeHTTP)
	a.Handle("/logout", svc.LogoutHandler("/"))

	a.SignIn("ada")
	if resp := a.Get("/private"); resp.StatusCode != http.StatusOK {
		t.Fatalf("signed in: status %d, want 200", resp.StatusCode)
	}
	site := a.Get("/private").Request.URL
	var stolen *http.Cookie
	for _, c := range a.Client().Jar.Cookies(site) {
		if c.Name == svc.CookieName() {
			stolen = c
		}
	}
	if stolen == nil {
		t.Fatalf("no session cookie in the jar for %s", site)
	}

	if resp := a.PostFormValues("/logout", url.Values{}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("logout: status %d, want 303", resp.StatusCode)
	}

	a.SignOut() // a fresh jar, holding only what is replayed into it
	a.Client().Jar.SetCookies(site, []*http.Cookie{stolen})
	if resp := a.Get("/private"); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("replayed cookie: status %d, want 401", resp.StatusCode)
	}
}
