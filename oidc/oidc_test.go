package oidc_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/the-maldridge/webapp/auth"
	"github.com/the-maldridge/webapp/db"
	"github.com/the-maldridge/webapp/oidc"
	"github.com/the-maldridge/webapp/oidc/oidctest"
	"github.com/the-maldridge/webapp/webapptest"
)

const appURL = "https://tasks.example.org"

var ada = oidctest.User{Subject: "0190b0c4-ada", Name: "Ada Lovelace", SessionID: "provider-session-1"}

type fixture struct {
	app      *webapptest.App
	svc      *auth.Service
	provider *oidctest.Provider
	// who is what the last request to a guarded route saw.
	who auth.AuthInfo
}

// newFixture is an application with a guarded page, signed in through a test
// provider. configure may alter the client's configuration.
func newFixture(t *testing.T, configure ...func(*oidc.Config)) *fixture {
	t.Helper()

	f := &fixture{app: webapptest.NewApp(t), provider: oidctest.New(t)}
	f.svc = f.app.InstallAuth(auth.WithServerSessions(), auth.WithoutPasswords())

	cfg := f.provider.Register("tasks", appURL)
	for _, fn := range configure {
		fn(&cfg)
	}
	sso, err := oidc.New(f.svc, cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := sso.Install(f.app.App); err != nil {
		t.Fatalf("Install: %v", err)
	}

	page := func(w http.ResponseWriter, r *http.Request) { f.who = f.svc.Info(r) }
	f.app.Handle("/private", f.app.Guarded(auth.Perm{}, page))
	f.app.Handle("/admin", f.app.Guarded(auth.P("TASKS", "ADMIN"), page))

	f.provider.SignInAs(ada)
	return f
}

// browse requests a path the way a browser navigating to it would.
func (f *fixture) browse(path string) *http.Response {
	f.app.T.Helper()
	r, err := http.NewRequest(http.MethodGet, path, nil)
	if err != nil {
		f.app.T.Fatal(err)
	}
	r.Header.Set("Accept", "text/html")
	return f.app.Do(r)
}

func (f *fixture) rows(t *testing.T) []oidc.Session {
	t.Helper()
	rows, err := db.G[oidc.Session](f.app.DB).Find(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func (f *fixture) wantStatus(t *testing.T, resp *http.Response, want int) {
	t.Helper()
	if resp.StatusCode != want {
		t.Fatalf("%s: status %d, want %d", resp.Request.URL.Path, resp.StatusCode, want)
	}
}

func (f *fixture) wantSignedOut(t *testing.T) {
	t.Helper()
	f.wantStatus(t, f.app.Get("/private"), http.StatusUnauthorized)
	if rows := f.rows(t); len(rows) != 0 {
		t.Errorf("a session was recorded: %+v", rows)
	}
}

func TestSignIn(t *testing.T) {
	f := newFixture(t)

	refused := f.browse("/private?tab=2")
	f.wantStatus(t, refused, http.StatusSeeOther)
	login := refused.Header.Get("Location")
	if want := "/auth/login?next=%2Fprivate%3Ftab%3D2"; login != want {
		t.Fatalf("redirected to %q, want %q", login, want)
	}

	back := f.app.Get(f.provider.Authorize(f.app.Get(login).Header.Get("Location")))
	f.wantStatus(t, back, http.StatusSeeOther)
	if got := back.Header.Get("Location"); got != "/private?tab=2" {
		t.Fatalf("returned to %q", got)
	}

	page := f.browse("/private")
	f.wantStatus(t, page, http.StatusOK)
	if f.who.User.Identity != ada.Subject || f.who.User.AuthedBy != auth.MechanismOIDC || f.who.SessionID == "" {
		t.Errorf("signed in as %+v", f.who)
	}
	rows := f.rows(t)
	if len(rows) != 1 || rows[0].SessionID != f.who.SessionID || rows[0].ProviderSID != ada.SessionID ||
		rows[0].Subject != ada.Subject || rows[0].IDToken == "" || rows[0].Issuer != f.provider.Issuer() {
		t.Errorf("rows = %+v", rows)
	}
}

func TestDisplayNameReachesThePage(t *testing.T) {
	f := newFixture(t)
	f.provider.SignIn(f.app, "/")

	body := webapptest.Body(t, f.browse("/admin"))
	if !strings.Contains(body, ada.Name) {
		t.Errorf("the page does not name the user:\n%s", body)
	}
}

func TestStoredGrantsApply(t *testing.T) {
	f := newFixture(t)
	f.provider.SignIn(f.app, "/")
	f.wantStatus(t, f.app.Get("/admin"), http.StatusForbidden)

	if err := f.svc.Grant(context.Background(), ada.Subject, "TASKS:ADMIN"); err != nil {
		t.Fatal(err)
	}
	f.wantStatus(t, f.app.Get("/admin"), http.StatusOK)
	if _, held := f.who.User.Groups["TASKS:ADMIN"]; !held {
		t.Errorf("the request does not see the grant: %v", f.who.User.Groups)
	}
}

func TestSignOut(t *testing.T) {
	f := newFixture(t)
	f.provider.SignIn(f.app, "/")
	f.wantStatus(t, f.app.Get("/private"), http.StatusOK)

	var stolen []*http.Cookie
	site := f.app.Get("/private").Request.URL
	stolen = f.app.Client().Jar.Cookies(site)

	out := f.app.PostFormValues(oidc.LogoutPath, url.Values{})
	f.wantStatus(t, out, http.StatusSeeOther)
	end, err := url.Parse(out.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(end.String(), f.provider.Issuer()) || end.Query().Get("id_token_hint") == "" {
		t.Fatalf("signed out to %q", end)
	}
	// The provider accepts the request and sends the browser home.
	if got := f.provider.Authorize(end.String()); got != "/" {
		t.Errorf("the provider returned to %q", got)
	}
	f.wantSignedOut(t)

	f.app.Client().Jar.SetCookies(site, stolen)
	f.wantStatus(t, f.app.Get("/private"), http.StatusUnauthorized)
}

func TestSigningInAgainReplacesTheSession(t *testing.T) {
	f := newFixture(t)
	f.provider.SignIn(f.app, "/")
	f.app.Get("/private")
	first := f.who.SessionID
	site := f.app.Get("/private").Request.URL
	old := f.app.Client().Jar.Cookies(site)

	f.provider.SignIn(f.app, "/")
	f.app.Get("/private")
	if f.who.SessionID == first {
		t.Fatal("the session was not replaced")
	}

	f.app.SignOut()
	f.app.Client().Jar.SetCookies(site, old)
	f.wantStatus(t, f.app.Get("/private"), http.StatusUnauthorized)
}

func TestCallbackNeedsThisBrowsersSignIn(t *testing.T) {
	f := newFixture(t)
	start := f.app.Get(oidc.LoginPath)
	callback := f.provider.Authorize(start.Header.Get("Location"))

	// Somebody else's browser, handed the same link.
	f.app.SignOut()
	f.wantStatus(t, f.app.Get(callback), http.StatusBadRequest)
	f.wantSignedOut(t)

	// A browser with a sign-in of its own in progress.
	f.app.Get(oidc.LoginPath)
	f.wantStatus(t, f.app.Get(callback), http.StatusBadRequest)
	f.wantSignedOut(t)
}

func TestCallbackCannotBeReplayed(t *testing.T) {
	f := newFixture(t)
	start := f.app.Get(oidc.LoginPath)
	site := start.Request.URL
	flow := f.app.Client().Jar.Cookies(site)
	callback := f.provider.Authorize(start.Header.Get("Location"))

	f.wantStatus(t, f.app.Get(callback), http.StatusSeeOther)
	f.app.SignOut()
	f.app.Client().Jar.SetCookies(site, flow)

	// Even holding the flow cookie again, the code is spent.
	f.wantStatus(t, f.app.Get(callback), http.StatusBadGateway)
	f.wantStatus(t, f.app.Get("/private"), http.StatusUnauthorized)
}

func TestSignInsInTwoTabs(t *testing.T) {
	f := newFixture(t)
	one := f.provider.Authorize(f.app.Get(oidc.LoginPath).Header.Get("Location"))
	two := f.provider.Authorize(f.app.Get(oidc.LoginPath).Header.Get("Location"))

	f.wantStatus(t, f.app.Get(one), http.StatusSeeOther)
	f.wantStatus(t, f.app.Get(two), http.StatusSeeOther)
}

func TestRefusedSignIns(t *testing.T) {
	for name, tc := range map[string]struct {
		arrange func(*fixture)
		want    int
	}{
		"the provider says no": {func(f *fixture) { f.provider.Deny() }, http.StatusForbidden},
		"wrong nonce":          {func(f *fixture) { f.provider.SendWrongNonce() }, http.StatusBadGateway},
		"a subject that case folding would change": {
			func(f *fixture) { f.provider.SignInAs(oidctest.User{Subject: "Ada"}) },
			http.StatusInternalServerError,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			tc.arrange(f)
			f.wantStatus(t, f.provider.SignIn(f.app, "/private"), tc.want)
			f.wantSignedOut(t)
		})
	}
}

func TestWrongKeyIsRefused(t *testing.T) {
	f := newFixture(t, func(c *oidc.Config) {
		c.Key = oidctest.New(t).Register("other", appURL).Key
	})
	f.wantStatus(t, f.provider.SignIn(f.app, "/"), http.StatusBadGateway)
	f.wantSignedOut(t)
}

func TestNextStaysOnThisSite(t *testing.T) {
	f := newFixture(t)
	for _, next := range []string{"https://evil.example/", "//evil.example", `/\evil.example`} {
		if got := f.provider.SignIn(f.app, next).Header.Get("Location"); got != "/" {
			t.Errorf("next=%q returned to %q", next, got)
		}
	}
}

func TestUnreachableProvider(t *testing.T) {
	// An address nothing listens on. Building the client must still work.
	f := newFixture(t, func(c *oidc.Config) { c.Issuer = "http://127.0.0.1:1" })
	f.wantStatus(t, f.app.Get(oidc.LoginPath), http.StatusServiceUnavailable)

	out := f.app.PostFormValues(oidc.LogoutPath, url.Values{})
	f.wantStatus(t, out, http.StatusSeeOther)
	if got := out.Header.Get("Location"); got != "/" {
		t.Errorf("signed out to %q, want /", got)
	}
}

func TestOnlyBrowsersAreRedirected(t *testing.T) {
	f := newFixture(t)

	resp := f.app.Get("/private")
	f.wantStatus(t, resp, http.StatusUnauthorized)
	if got := resp.Header.Get("WWW-Authenticate"); got != "" {
		t.Errorf("WWW-Authenticate = %q from an application with no passwords", got)
	}

	// Signed in and refused is not a reason to sign in again.
	f.provider.SignIn(f.app, "/")
	f.wantStatus(t, f.browse("/admin"), http.StatusForbidden)
}

func TestNewRejectsBadConfiguration(t *testing.T) {
	provider := oidctest.New(t)
	app := webapptest.NewApp(t)
	svc := app.InstallAuth(auth.WithServerSessions())
	good := provider.Register("tasks", appURL)

	for name, breakIt := range map[string]func(*oidc.Config){
		"plain http issuer": func(c *oidc.Config) { c.Issuer = "http://id.example.org" },
		"plain http app":    func(c *oidc.Config) { c.ExternalURL = "http://tasks.example.org" },
		"app under a path":  func(c *oidc.Config) { c.ExternalURL = appURL + "/tasks" },
		"no client ID":      func(c *oidc.Config) { c.ClientID = "" },
		"no key ID":         func(c *oidc.Config) { c.KeyID = "" },
		"no key":            func(c *oidc.Config) { c.Key = nil },
		"two keys":          func(c *oidc.Config) { c.KeyFile = "/dev/null" },
		"unreadable key":    func(c *oidc.Config) { c.Key = []byte("not a key") },
	} {
		cfg := good
		breakIt(&cfg)
		if _, err := oidc.New(svc, cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	stateless := webapptest.NewApp(t).InstallAuth()
	if _, err := oidc.New(stateless, good); err == nil {
		t.Error("accepted a service without server-side sessions")
	}
}

// The cookie's name carries only the start of the state, so the whole value
// still has to be compared.
func TestStateMustMatchExactly(t *testing.T) {
	f := newFixture(t)
	callback, err := url.Parse(f.provider.Authorize(f.app.Get(oidc.LoginPath).Header.Get("Location")))
	if err != nil {
		t.Fatal(err)
	}
	q := callback.Query()
	q.Set("state", q.Get("state")[:8]+"tampered")
	callback.RawQuery = q.Encode()

	f.wantStatus(t, f.app.Get(callback.String()), http.StatusBadRequest)
	f.wantSignedOut(t)
}

// The name is whatever the provider says it is, and it is printed on pages.
func TestDisplayNameIsEscaped(t *testing.T) {
	f := newFixture(t)
	f.provider.SignInAs(oidctest.User{Subject: "u1", Name: "<script>x</script>"})
	f.provider.SignIn(f.app, "/")

	body := webapptest.Body(t, f.browse("/admin"))
	if strings.Contains(body, "<script>x") || !strings.Contains(body, "&lt;script&gt;x") {
		t.Errorf("the name was not escaped:\n%s", body)
	}
}
