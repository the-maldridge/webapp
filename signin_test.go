package webapp_test

import (
	"net/http"
	"testing"

	"github.com/the-maldridge/webapp/auth"
	"github.com/the-maldridge/webapp/webapptest"
)

func TestSetSignInRoutes(t *testing.T) {
	a := webapptest.NewApp(t)
	a.InstallAuth()
	guarded := a.Guarded(auth.P("TASKS", "VIEW"), func(http.ResponseWriter, *http.Request) {})
	a.Handle("/private", guarded)
	a.Handle("/sso", guarded)

	for _, bad := range []string{"", "sso", "//evil.example", "https://evil.example/", "/a?b=c"} {
		if err := a.SetSignInRoutes(bad, "/out"); err == nil {
			t.Errorf("SetSignInRoutes(%q) accepted", bad)
		}
	}
	if err := a.SetSignInRoutes("/sso", "/sso/out"); err != nil {
		t.Fatal(err)
	}

	ask := func(method, path, accept string) *http.Response {
		r, err := http.NewRequest(method, path, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Accept", accept)
		return a.Do(r)
	}

	resp := ask(http.MethodGet, "/private?x=1&y=2", "text/html")
	if got := resp.Header.Get("Location"); resp.StatusCode != http.StatusSeeOther ||
		got != "/sso?next=%2Fprivate%3Fx%3D1%26y%3D2" {
		t.Errorf("browser: status %d, Location %q", resp.StatusCode, got)
	}

	for name, resp := range map[string]*http.Response{
		"an API client":    ask(http.MethodGet, "/private", "application/json"),
		"no preference":    ask(http.MethodGet, "/private", ""),
		"the sign-in path": ask(http.MethodGet, "/sso", "text/html"),
	} {
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401", name, resp.StatusCode)
		}
	}

	a.SignIn("ada")
	if resp := ask(http.MethodGet, "/private", "text/html"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("signed in without the grant: status %d, want 403", resp.StatusCode)
	}
}
