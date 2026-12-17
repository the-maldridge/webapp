package adminui_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/the-maldridge/authware"

	"github.com/the-maldridge/webapp"
	"github.com/the-maldridge/webapp/adminui"
	"github.com/the-maldridge/webapp/auth"
	"github.com/the-maldridge/webapp/webapptest"
)

// The tests below treat the module as an operator does: one gated screen, and a
// JSON API that must agree with it. They deliberately go through HTTP rather
// than calling the handlers, because most of what this module is responsible
// for lives in the wiring: whether the guard is actually attached, whether the
// auth service that arrives after construction is the one the handlers use, and
// whether a secret stops being readable once it has been shown.

const rootPassword = "correct-horse-battery"

// newAdminApp builds an application with the module installed and
// authentication over the test database.
func newAdminApp(t *testing.T) *webapptest.App {
	t.Helper()

	a := webapptest.NewApp(t, webapp.WithModule(adminui.Info))
	a.InstallAuth()
	return a
}

// signInAs puts a session for identity in the client's jar and grants the
// groups in the store as well, so a screen and a bearer token for the same
// principal agree about who it is.
func signInAs(t *testing.T, a *webapptest.App, identity string, groups ...string) {
	t.Helper()

	a.Account(identity, rootPassword, groups...)
	a.SignIn(identity, groups...)
}

// signInRoot signs in as a core administrator and leaves the client holding a
// CSRF cookie, which is what the first GET is for rather than an assertion.
func signInRoot(t *testing.T, a *webapptest.App) {
	t.Helper()

	signInAs(t, a, "root", auth.CoreAdmin().String())
	if resp := a.Get("/ui/admin/"); resp.StatusCode != http.StatusOK {
		t.Fatalf("core admin overview: status %d", resp.StatusCode)
	}
	if a.CSRFToken() == "" {
		t.Fatal("the overview page left the client with no CSRF token")
	}
}

// api sends a JSON request as the current session, carrying the CSRF header a
// browser would have to send for the same call.
func api(t *testing.T, a *webapptest.App, method, path, body string) *http.Response {
	t.Helper()

	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, path, reader)
	if err != nil {
		t.Fatalf("build %s %s: %v", method, path, err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token := a.CSRFToken(); token != "" {
		req.Header.Set("X-CSRF-Token", token)
	}
	return a.Do(req)
}

func TestOverviewIsGatedOnCoreAdmin(t *testing.T) {
	a := newAdminApp(t)

	if resp := a.Get("/ui/admin/"); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("anonymous overview = %d, want 401", resp.StatusCode)
	}

	// A module administrator is powerful and still not enough: the screen can
	// hand out CORE:ADMIN, so anything less than CORE:ADMIN would be a gate a
	// determined holder could open from the inside.
	signInAs(t, a, "operator", "POTD:ADMIN")
	resp := a.Get("/ui/admin/")
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("module admin overview = %d, want 403", resp.StatusCode)
	}
	if body := webapptest.Body(t, resp); strings.Contains(body, "New principal") {
		t.Error("the refused overview still rendered its controls")
	}

	signInRoot(t, a)
	body := webapptest.Body(t, a.Get("/ui/admin/"))
	for _, want := range []string{"Access control", "New principal"} {
		if !strings.Contains(body, want) {
			t.Errorf("core admin overview is missing %q", want)
		}
	}
}

func TestEveryRouteIsGated(t *testing.T) {
	a := newAdminApp(t)

	// A single forgotten guard is the failure mode this table exists to catch,
	// so it enumerates the routes rather than sampling them.
	routes := []struct{ method, path string }{
		{http.MethodGet, "/ui/admin/"},
		{http.MethodGet, "/ui/admin/users"},
		{http.MethodGet, "/ui/admin/user?identity=root"},
		{http.MethodPost, "/ui/admin/user/permissions"},
		{http.MethodGet, "/ui/admin/groups"},
		{http.MethodGet, "/ui/admin/group?name=x"},
		{http.MethodPost, "/ui/admin/group/permissions"},
		{http.MethodPost, "/ui/admin/principal"},
		{http.MethodPost, "/ui/admin/membership/add"},
		{http.MethodPost, "/ui/admin/membership/remove"},
		{http.MethodPost, "/ui/admin/implication/add"},
		{http.MethodPost, "/ui/admin/implication/remove"},
		{http.MethodPost, "/ui/admin/token"},
		{http.MethodPost, "/ui/admin/token/revoke"},
		{http.MethodGet, "/api/admin/grants?identity=root"},
		{http.MethodPost, "/api/admin/grants"},
		{http.MethodDelete, "/api/admin/grants?identity=root&group=x"},
		{http.MethodGet, "/api/admin/implications"},
		{http.MethodPost, "/api/admin/implications"},
		{http.MethodDelete, "/api/admin/implications?group=x&perm=A:B"},
		{http.MethodGet, "/api/admin/tokens?identity=root"},
		{http.MethodPost, "/api/admin/tokens"},
		{http.MethodDelete, "/api/admin/tokens/1"},
	}

	for _, route := range routes {
		req, err := http.NewRequest(route.method, route.path, nil)
		if err != nil {
			t.Fatalf("%s %s: %v", route.method, route.path, err)
		}
		resp := a.Do(req)
		// A safe method with no identity is "who are you"; an unsafe one can be
		// refused earlier, by the cross-site check that runs ahead of the
		// guard, and that answer is also correct. What must never happen is a
		// handler running.
		switch route.method {
		case http.MethodGet:
			if resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("anonymous %s %s = %d, want 401", route.method, route.path, resp.StatusCode)
			}
		default:
			if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
				t.Errorf("anonymous %s %s = %d, want 401 or 403", route.method, route.path, resp.StatusCode)
			}
		}
		resp.Body.Close()
	}
}

func TestMembershipRoundTrip(t *testing.T) {
	a := newAdminApp(t)
	signInRoot(t, a)

	// The grant has to be visible in the API, which reads the store, and in the
	// screen, which reads the store plus the implications: a write that only
	// lands in one place is the bug this asserts against.
	resp := a.PostFormValues("/ui/admin/membership/add", url.Values{
		"identity": {"someone"},
		"group":    {"potd:resolve"},
	})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("grant = %d, want 303", resp.StatusCode)
	}
	if got := resp.Header.Get("Location"); got != "/ui/admin/user?identity=someone" {
		t.Errorf("grant redirects to %q, want the identity's own view", got)
	}

	if body := grantsJSON(t, a, "someone"); !strings.Contains(body, "POTD:RESOLVE") {
		t.Errorf("grants after adding = %s, want POTD:RESOLVE", body)
	}

	// A colon is legal in a stored group name, which is the whole reason this
	// screen exists: the file-backed sources cannot express one.
	resp = a.PostFormValues("/ui/admin/membership/remove", url.Values{
		"identity": {"someone"},
		"group":    {"POTD:RESOLVE"},
		"confirm":  {"yes"},
	})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("revoke = %d, want 303", resp.StatusCode)
	}
	if body := grantsJSON(t, a, "someone"); strings.Contains(body, "POTD:RESOLVE") {
		t.Errorf("grants after removing = %s, want it gone", body)
	}
}

func TestImplicationRoundTrip(t *testing.T) {
	a := newAdminApp(t)
	signInRoot(t, a)

	resp := api(t, a, http.MethodPost, "/api/admin/implications", `{"group":"potd-operators","perm":"potd:admin"}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("new implication = %d, want 201", resp.StatusCode)
	}
	resp.Body.Close()

	// Applying the same desired state twice is a retry, not a conflict.
	resp = api(t, a, http.MethodPost, "/api/admin/implications", `{"group":"potd-operators","perm":"potd:admin"}`)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("repeat implication = %d, want 200", resp.StatusCode)
	}
	resp.Body.Close()

	listed := jsonString(t, api(t, a, http.MethodGet, "/api/admin/implications", ""))
	if !strings.Contains(listed, "POTD-OPERATORS") || !strings.Contains(listed, "POTD:ADMIN") {
		t.Fatalf("implication list = %s, want the new row", listed)
	}

	resp = api(t, a, http.MethodDelete, "/api/admin/implications?group=potd-operators&perm=potd:admin", "")
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("remove implication = %d, want 204", resp.StatusCode)
	}
	listed = jsonString(t, api(t, a, http.MethodGet, "/api/admin/implications", ""))
	if strings.Contains(listed, "POTD-OPERATORS") {
		t.Errorf("implication list after remove = %s, want it gone", listed)
	}
}

func TestImplicationAdmitsWithoutMembership(t *testing.T) {
	a := newAdminApp(t)
	signInRoot(t, a)

	// The point of an implication is that a group a source could report reaches
	// a permission it could not spell, so the effect has to be observable
	// through the framework's own check rather than only through this screen.
	resp := api(t, a, http.MethodPost, "/api/admin/implications", `{"group":"potd-operators","perm":"potd:admin"}`)
	resp.Body.Close()

	// The group has to be in the store, not only in the session: the implication
	// is applied where memberships are read from the database, which is what the
	// .htgroup and LDAP sources can never populate.
	signInAs(t, a, "plain", "potd-operators")
	if resp := a.Get("/ui/admin/"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("implied permission reached the admin screen: %d", resp.StatusCode)
	}
	if ok, err := a.Auth.HasPerm(t.Context(), "plain", auth.P("potd", "admin")); err != nil || !ok {
		t.Errorf("HasPerm through implication = %v, %v; want true", ok, err)
	}
}

func TestGrantAPIValidation(t *testing.T) {
	a := newAdminApp(t)
	signInRoot(t, a)

	cases := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"list without identity", http.MethodGet, "/api/admin/grants", ""},
		{"blank identity", http.MethodGet, "/api/admin/grants?identity=%20", ""},
		{"grant without body", http.MethodPost, "/api/admin/grants", ""},
		{"grant without identity", http.MethodPost, "/api/admin/grants", `{"group":"staff"}`},
		{"grant without group", http.MethodPost, "/api/admin/grants", `{"identity":"someone"}`},
		{"grant unknown field", http.MethodPost, "/api/admin/grants", `{"identity":"someone","group":"staff","admin":true}`},
		{"grant malformed group", http.MethodPost, "/api/admin/grants", `{"identity":"someone","group":"has spaces"}`},
		{"revoke without group", http.MethodDelete, "/api/admin/grants?identity=someone", ""},
		{"implication without perm", http.MethodPost, "/api/admin/implications", `{"group":"staff"}`},
		{"implication malformed perm", http.MethodPost, "/api/admin/implications", `{"group":"staff","perm":"nocolons"}`},
		{"implication delete without perm", http.MethodDelete, "/api/admin/implications?group=staff", ""},
		{"tokens without identity", http.MethodGet, "/api/admin/tokens", ""},
	}

	for _, tc := range cases {
		resp := api(t, a, tc.method, tc.path, tc.body)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", tc.name, resp.StatusCode)
		}
		resp.Body.Close()
	}
}

func TestTokenLifecycle(t *testing.T) {
	a := newAdminApp(t)
	signInRoot(t, a)

	// A credential for an identity nothing else knows about authenticates as
	// nobody, so the principal has to be created first and said so.
	resp := api(t, a, http.MethodPost, "/api/admin/tokens", `{"identity":"ghost","name":"ci"}`)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("token for unknown principal = %d, want 404", resp.StatusCode)
	}
	resp.Body.Close()

	resp = a.PostFormValues("/ui/admin/principal", url.Values{"identity": {"ci-bot"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("create principal = %d, want 303", resp.StatusCode)
	}
	resp.Body.Close()

	resp = api(t, a, http.MethodPost, "/api/admin/tokens", `{"identity":"ci-bot","name":"terraform","expires_days":30}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("issue token = %d, want 201", resp.StatusCode)
	}
	var created struct {
		ID       uint   `json:"id"`
		Identity string `json:"identity"`
		Name     string `json:"name"`
		Prefix   string `json:"prefix"`
		Token    string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	resp.Body.Close()
	if created.Token == "" || created.ID == 0 || created.Prefix == "" {
		t.Fatalf("token response is incomplete: %+v", created)
	}
	if created.Identity != "ci-bot" || created.Name != "terraform" {
		t.Errorf("token response identifies %q/%q, want ci-bot/terraform", created.Identity, created.Name)
	}

	// Listing must never repeat the secret, only what identifies it.
	listed := jsonString(t, api(t, a, http.MethodGet, "/api/admin/tokens?identity=ci-bot", ""))
	if strings.Contains(listed, created.Token) {
		t.Error("the token list repeated the plaintext credential")
	}
	if !strings.Contains(listed, created.Prefix) {
		t.Errorf("token list = %s, want the prefix %q so the rows are distinguishable", listed, created.Prefix)
	}

	resp = api(t, a, http.MethodDelete, "/api/admin/tokens/1", "")
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("revoke token = %d, want 204", resp.StatusCode)
	}
	after := jsonString(t, api(t, a, http.MethodGet, "/api/admin/tokens?identity=ci-bot", ""))
	if !strings.Contains(after, `"disabled":true`) {
		t.Errorf("token list after revoke = %s, want disabled", after)
	}
}

func TestIssuedTokenAuthenticatesAPIWrites(t *testing.T) {
	a := newAdminApp(t)
	signInRoot(t, a)

	// Terraform is the reason the API exists, so the end-to-end shape is worth
	// one test: a bearer token whose groups the operator edited in this screen
	// drives the same endpoints a browser session does.
	resp := a.PostFormValues("/ui/admin/principal", url.Values{"identity": {"terra"}})
	resp.Body.Close()
	resp = api(t, a, http.MethodPost, "/api/admin/tokens", `{"identity":"terra","name":"ci"}`)
	var created struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatalf("decode token: %v", err)
	}
	resp.Body.Close()

	res := bearer(t, a, created.Token)
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("unprivileged bearer token = %d, want 403", res.StatusCode)
	}
	res.Body.Close()

	resp = a.PostFormValues("/ui/admin/membership/add", url.Values{
		"identity": {"terra"},
		"group":    {auth.CoreAdmin().String()},
	})
	resp.Body.Close()

	res = bearer(t, a, created.Token)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("privileged bearer token = %d, want 200", res.StatusCode)
	}
	res.Body.Close()
}

// bearer sends a request carrying only an Authorization header. It goes straight
// to the handler rather than through the test client, whose cookie jar would
// otherwise add the signed-in operator's session and answer the question about
// the wrong principal.
func bearer(t *testing.T, a *webapptest.App, token string) *http.Response {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, "/api/admin/grants?identity=terra", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	a.Handler.ServeHTTP(rec, req)
	return rec.Result()
}

func TestSessionWritesNeedCSRF(t *testing.T) {
	a := newAdminApp(t)
	signInRoot(t, a)

	resp := a.PostFormNoCSRF("/ui/admin/membership/add", "identity=victim&group=core:admin")
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("forged grant = %d, want 403", resp.StatusCode)
	}
	if groups := grantsJSON(t, a, "victim"); strings.Contains(groups, "CORE:ADMIN") {
		t.Errorf("forged grant changed the store: %s", groups)
	}
}

func TestPrincipalHasNoPassword(t *testing.T) {
	a := newAdminApp(t)
	signInRoot(t, a)

	resp := a.PostFormValues("/ui/admin/principal", url.Values{"identity": {"svc-build"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("create principal = %d, want 303", resp.StatusCode)
	}
	resp.Body.Close()

	acct, err := a.Auth.Account(t.Context(), "svc-build")
	if err != nil {
		t.Fatalf("read created principal: %v", err)
	}
	if acct.PasswordHash != "" {
		t.Error("a created principal has a password hash")
	}
	if _, err := a.Auth.Authenticate(t.Context(), "svc-build", "anything"); err == nil {
		t.Error("a created principal can sign in by password")
	}
}

func TestNavigationItemIsPermissionFiltered(t *testing.T) {
	a := newAdminApp(t)
	signInRoot(t, a)

	body := webapptest.Body(t, a.Get("/ui/admin/"))
	if !strings.Contains(body, "Access control") {
		t.Fatal("the module's own nav label never rendered")
	}
}

// grantsJSON returns one identity's stored memberships as JSON text.
func grantsJSON(t *testing.T, a *webapptest.App, identity string) string {
	t.Helper()
	return jsonString(t, api(t, a, http.MethodGet, "/api/admin/grants?identity="+url.QueryEscape(identity), ""))
}

// jsonString reads a response body, failing the test on a read error.
func jsonString(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s %s = %d, want 200", resp.Request.Method, resp.Request.URL.Path, resp.StatusCode)
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(raw)
}

func TestUIRefusesTokenForUnknownPrincipal(t *testing.T) {
	a := newAdminApp(t)
	signInRoot(t, a)

	resp := a.PostFormValues("/ui/admin/token", url.Values{"identity": {"ghost"}, "name": {"ci"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("token for unknown principal = %d, want 303 back to the overview", resp.StatusCode)
	}
	listed := jsonString(t, api(t, a, http.MethodGet, "/api/admin/tokens?identity=ghost", ""))
	if !strings.Contains(listed, `"tokens":[]`) {
		t.Errorf("a token was issued for an unknown principal: %s", listed)
	}
	page := jsonString(t, a.Get(resp.Header.Get("Location")))
	if !strings.Contains(page, "No such principal") {
		t.Errorf("the overview does not say why the token was refused:\n%s", page)
	}
}

// The page is the only chance to copy the token, and the form's default is an
// expiring one, so it has to render with an expiry as well as without.
func TestUITokenWithExpiryIsShown(t *testing.T) {
	a := newAdminApp(t)
	signInRoot(t, a)

	issued := jsonString(t, a.PostFormValues("/ui/admin/token",
		url.Values{"identity": {"root"}, "name": {"ci"}, "expires_days": {"30"}}))
	want := time.Now().Add(30 * 24 * time.Hour).Format("2006-01-02")
	if !strings.Contains(issued, "Copy it now") || !strings.Contains(issued, want) {
		t.Errorf("the token page does not show the token and its expiry %s:\n%s", want, issued)
	}
}

func TestUITokenIssueLeavesNoFlashBehind(t *testing.T) {
	a := newAdminApp(t)
	signInRoot(t, a)
	a.PostFormValues("/ui/admin/principal", url.Values{"identity": {"ci-bot"}}).Body.Close()
	a.Get("/ui/admin/user?identity=ci-bot").Body.Close() // takes the principal's flash

	issued := jsonString(t, a.PostFormValues("/ui/admin/token",
		url.Values{"identity": {"ci-bot"}, "name": {"ci"}}))
	if !strings.Contains(issued, "Copy it now") {
		t.Fatalf("the token page does not say to copy the token:\n%s", issued)
	}
	next := jsonString(t, a.Get("/ui/admin/user?identity=ci-bot"))
	if strings.Contains(next, "Token issued") {
		t.Error("the page after the token still announces it, when it can no longer be copied")
	}
}

// asToken sends a request authenticated by a bearer token alone, so that the
// caller's groups are exactly what the database says.
func asToken(t *testing.T, a *webapptest.App, token, method, path string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	a.Handler.ServeHTTP(rec, req)
	return rec
}

func rootToken(t *testing.T, a *webapptest.App, groups ...string) string {
	t.Helper()
	a.Account("root", rootPassword, groups...)
	result, err := a.Auth.NewToken(t.Context(), "root", "test", 0)
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	return result.Token
}

func held(t *testing.T, a *webapptest.App, identity, name string) bool {
	t.Helper()
	groups, err := a.Auth.Groups(t.Context(), identity)
	if err != nil {
		t.Fatalf("groups: %v", err)
	}
	_, ok := groups[name]
	return ok
}

func TestCannotRevokeOwnDirectAdmin(t *testing.T) {
	a := newAdminApp(t)
	token := rootToken(t, a, "CORE:ADMIN")
	form := url.Values{"identity": {"Root"}, "group": {"core:admin"}, "confirm": {"yes"}}

	asToken(t, a, token, http.MethodPost, "/ui/admin/membership/remove", form)
	asToken(t, a, token, http.MethodPost, "/ui/admin/user/permissions", url.Values{"identity": {"root"}, "confirm": {"yes"}})
	rec := asToken(t, a, token, http.MethodDelete, "/api/admin/grants?identity=root&group=core:admin", nil)
	if rec.Code != http.StatusConflict {
		t.Errorf("API self-revoke = %d, want 409", rec.Code)
	}
	if !held(t, a, "root", "CORE:ADMIN") {
		t.Fatal("an administrator removed their own CORE:ADMIN")
	}
}

func TestCannotRevokeOwnInheritedAdmin(t *testing.T) {
	a := newAdminApp(t)
	token := rootToken(t, a, "staff")
	if err := a.Auth.GrantGroupPermission(t.Context(), "staff", "core:admin"); err != nil {
		t.Fatalf("implication: %v", err)
	}

	asToken(t, a, token, http.MethodPost, "/ui/admin/membership/remove",
		url.Values{"identity": {"root"}, "group": {"staff"}, "confirm": {"yes"}})
	asToken(t, a, token, http.MethodPost, "/ui/admin/group/permissions",
		url.Values{"group": {"staff"}, "confirm": {"yes"}})
	rec := asToken(t, a, token, http.MethodDelete, "/api/admin/implications?group=staff&perm=core:admin", nil)
	if rec.Code != http.StatusConflict {
		t.Errorf("API self-revoke = %d, want 409", rec.Code)
	}
	if !held(t, a, "root", "STAFF") {
		t.Error("left the group that made them an administrator")
	}
	if rows, err := a.Auth.ListGroupPermissions(t.Context()); err != nil || len(rows) != 1 {
		t.Errorf("implications = %v, %v; want the CORE:ADMIN row kept", rows, err)
	}
}

func TestRedundantAdminRouteMayBeRemoved(t *testing.T) {
	a := newAdminApp(t)
	token := rootToken(t, a, "CORE:ADMIN", "staff")
	if err := a.Auth.GrantGroupPermission(t.Context(), "staff", "core:admin"); err != nil {
		t.Fatalf("implication: %v", err)
	}
	rec := asToken(t, a, token, http.MethodDelete, "/api/admin/grants?identity=root&group=core:admin", nil)
	if rec.Code != http.StatusNoContent {
		t.Errorf("removing a redundant grant = %d, want 204", rec.Code)
	}
}

func TestRevocationNeedsConfirmation(t *testing.T) {
	a := newAdminApp(t)
	signInRoot(t, a)
	a.Account("ada", rootPassword, "staff", "core:admin")

	resp := a.PostFormValues("/ui/admin/user/permissions", url.Values{"identity": {"ada"}})
	page := jsonString(t, resp)
	if !strings.Contains(page, "Remove CORE:ADMIN") || !held(t, a, "ada", "CORE:ADMIN") {
		t.Fatalf("unticking must ask first:\n%s", page)
	}
	a.PostFormValues("/ui/admin/user/permissions", url.Values{"identity": {"ada"}, "confirm": {"yes"}}).Body.Close()
	if held(t, a, "ada", "CORE:ADMIN") {
		t.Error("confirmed removal did not happen")
	}
	if !held(t, a, "ada", "STAFF") {
		t.Error("saving the cards removed a plain group")
	}
}

func TestGroupCardsSaveImplications(t *testing.T) {
	a := newAdminApp(t)
	signInRoot(t, a)

	resp := a.PostFormValues("/ui/admin/group/permissions",
		url.Values{"group": {"staff"}, "permissions": {"CORE:ADMIN", "NOT:DECLARED"}})
	resp.Body.Close()
	rows, err := a.Auth.ListGroupPermissions(t.Context())
	if err != nil || len(rows) != 1 || rows[0].Perm != "CORE:ADMIN" {
		t.Fatalf("implications = %v, %v; want only the declared one", rows, err)
	}
	page := jsonString(t, a.Get("/ui/admin/group?name=staff"))
	if !strings.Contains(page, `value="CORE:ADMIN" checked`) {
		t.Errorf("the saved permission is not ticked:\n%s", page)
	}
	a.Account("ada", rootPassword, "staff")
	page = jsonString(t, a.Get("/ui/admin/user?identity=ada"))
	if !strings.Contains(page, `value="CORE:ADMIN" checked disabled`) || !strings.Contains(page, "via STAFF") {
		t.Errorf("an inherited permission is not shown as locked:\n%s", page)
	}
}

// fileBackend stands in for .htgroup or LDAP: groups held outside the database.
type fileBackend struct {
	groups map[string]struct{}
	err    error
}

func (fileBackend) Name() string { return "htpasswd" }
func (fileBackend) AuthUserPassword(context.Context, string, string) error {
	return auth.ErrBadCredential
}
func (f fileBackend) UserGroups(context.Context, string) (map[string]struct{}, error) {
	return f.groups, f.err
}

func TestBackendGroupsShowAsLockedBoxes(t *testing.T) {
	a := webapptest.NewApp(t, webapp.WithModule(adminui.Info))
	a.InstallAuth(auth.WithMechanism(fileBackend{groups: map[string]struct{}{"operators": {}}}))
	signInRoot(t, a)
	if err := a.Auth.GrantGroupPermission(t.Context(), "operators", "core:admin"); err != nil {
		t.Fatalf("implication: %v", err)
	}

	page := jsonString(t, a.Get("/ui/admin/user?identity=ada"))
	for _, want := range []string{`value="CORE:ADMIN" checked disabled`, "via OPERATORS (htpasswd)"} {
		if !strings.Contains(page, want) {
			t.Errorf("user page is missing %q:\n%s", want, page)
		}
	}
	// Saving the page must not copy a backend's group into the database.
	a.PostFormValues("/ui/admin/user/permissions", url.Values{"identity": {"ada"}}).Body.Close()
	if held(t, a, "ada", "CORE:ADMIN") || held(t, a, "ada", "OPERATORS") {
		t.Error("saving wrote a backend grant to the database")
	}
}

func TestUnreadableBackendIsReported(t *testing.T) {
	a := webapptest.NewApp(t, webapp.WithModule(adminui.Info))
	a.InstallAuth(auth.WithMechanism(fileBackend{err: errors.New("directory is down")}))
	signInRoot(t, a)

	page := jsonString(t, a.Get("/ui/admin/user?identity=ada"))
	if !strings.Contains(page, "Could not read groups from htpasswd") {
		t.Errorf("a partial answer looks complete:\n%s", page)
	}
}

// listingMech is a backend that can enumerate its groups.
type listingMech struct{ err error }

func (listingMech) Name() string { return "listing" }

func (listingMech) AuthUserPassword(context.Context, string, string) error {
	return auth.ErrUnknownAccount
}

func (listingMech) UserGroups(context.Context, string) (map[string]struct{}, error) {
	return nil, nil
}

func (m listingMech) ListGroups(context.Context, authware.ListQuery) ([]string, bool, error) {
	if m.err != nil {
		return nil, false, m.err
	}
	return []string{"ops", "Domain Users"}, false, nil
}

func TestUIGroupsIncludesBackendGroups(t *testing.T) {
	a := webapptest.NewApp(t, webapp.WithModule(adminui.Info))
	a.InstallAuth(auth.WithMechanism(listingMech{}))
	signInRoot(t, a)

	page := jsonString(t, a.Get("/ui/admin/groups"))
	for _, want := range []string{`href="/ui/admin/group?name=OPS"`, "listing", `href="/ui/admin/group?name=DOMAIN+USERS"`} {
		if !strings.Contains(page, want) {
			t.Errorf("groups page lacks %q:\n%s", want, page)
		}
	}
}

func TestUIGroupsSurvivesAnUnreadableBackend(t *testing.T) {
	a := webapptest.NewApp(t, webapp.WithModule(adminui.Info))
	a.InstallAuth(auth.WithMechanism(listingMech{err: errors.New("down")}))
	signInRoot(t, a)

	if page := jsonString(t, a.Get("/ui/admin/groups")); !strings.Contains(page, "Could not read groups from listing") {
		t.Errorf("the page does not say the backend could not be read:\n%s", page)
	}
}

func (listingMech) ListUsers(context.Context, authware.ListQuery) ([]string, bool, error) {
	return []string{"Zed", "root"}, false, nil
}

func TestUIUsersIncludesBackendUsers(t *testing.T) {
	a := webapptest.NewApp(t, webapp.WithModule(adminui.Info))
	a.InstallAuth(auth.WithMechanism(listingMech{}))
	signInRoot(t, a)

	page := jsonString(t, a.Get("/ui/admin/users"))
	for _, want := range []string{`href="/ui/admin/user?identity=zed"`, "database, listing"} {
		if !strings.Contains(page, want) {
			t.Errorf("users page lacks %q:\n%s", want, page)
		}
	}
}

// The page is the whole list, not the first page of the database's.
func TestUIUsersShowsEveryAccount(t *testing.T) {
	a := newAdminApp(t)
	signInRoot(t, a)
	for i := range 250 {
		if _, err := a.Auth.NewPrincipal(context.Background(), fmt.Sprintf("bot%03d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if page := jsonString(t, a.Get("/ui/admin/users")); !strings.Contains(page, "identity=bot249") {
		t.Error("an account beyond the first 200 is missing")
	}
}

// A directory's group may have a space in its name. It can be given
// permissions, and still cannot be given database members.
func TestUIMapsASpacedBackendGroup(t *testing.T) {
	a := webapptest.NewApp(t, webapp.WithModule(adminui.Info))
	a.InstallAuth(auth.WithMechanism(listingMech{}))
	signInRoot(t, a)

	saved := a.PostFormValues("/ui/admin/group/permissions",
		url.Values{"group": {"Domain Users"}, "permissions": {"CORE:ADMIN"}})
	saved.Body.Close()
	if saved.StatusCode != http.StatusSeeOther {
		t.Fatalf("saving the mapping = %d", saved.StatusCode)
	}
	held, err := a.Auth.EffectiveGroups(context.Background(), "nobody", map[string]struct{}{"Domain Users": {}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := held["CORE:ADMIN"]; !ok {
		t.Errorf("the mapping does not apply to the backend's group: %v", held)
	}
	if page := jsonString(t, a.Get("/ui/admin/group?name=Domain+Users")); !strings.Contains(page, `value="CORE:ADMIN" checked`) {
		t.Errorf("the group page does not show the mapping:\n%s", page)
	}
	if err := a.Auth.Grant(context.Background(), "root", "Domain Users"); err == nil {
		t.Error("a database membership was accepted for a name with a space")
	}
}
