package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSSOSessionsReadGroupsFromTheStore(t *testing.T) {
	svc := newTestService(t)
	rec := httptest.NewRecorder()
	err := svc.Issue(rec, User{Identity: "u1", AuthedBy: MechanismOIDC, Groups: map[string]struct{}{"SEALED:IN": {}}})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	mustGrant(t, svc, "u1", "TASKS:EDIT")

	user, ok := svc.User(withCookie(responseCookie(t, rec, svc.CookieName())))
	if !ok {
		t.Fatal("not signed in")
	}
	if _, held := user.Groups["TASKS:EDIT"]; !held || len(user.Groups) != 1 {
		t.Errorf("groups = %v, want only the stored grant", user.Groups)
	}
}

func TestWithoutPasswords(t *testing.T) {
	handle := newTestDB(t)
	mustCreateAccount(t, newTestServiceOn(t, handle), "ada", testPassword)
	svc := newTestServiceOn(t, handle, WithoutPasswords())

	if svc.HasPasswords() {
		t.Error("HasPasswords is true")
	}
	if _, err := svc.Authenticate(context.Background(), "ada", testPassword); err == nil {
		t.Fatal("a password was accepted")
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.SetBasicAuth("ada", testPassword)
	if info := svc.Info(r); info.Via != ViaNone {
		t.Errorf("Basic authenticated: %+v", info)
	}

	// Tokens are a separate chain.
	token, err := svc.NewToken(context.Background(), "ada", "ci", 0)
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	if _, err := svc.AuthenticateToken(context.Background(), token.Token); err != nil {
		t.Errorf("AuthenticateToken: %v", err)
	}
}

func TestSealer(t *testing.T) {
	svc := newTestService(t)
	one, err := svc.Sealer("one")
	if err != nil {
		t.Fatalf("Sealer: %v", err)
	}
	other, _ := svc.Sealer("other")

	sealed, err := one.Seal(map[string]string{"a": "b"})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	var out map[string]string
	if !one.Open(sealed, &out) || out["a"] != "b" {
		t.Errorf("Open = %v", out)
	}
	if other.Open(sealed, &out) {
		t.Error("another purpose opened the value")
	}
	if _, ok := svc.codec.open(sealed); ok {
		t.Error("a sealed value opened as a session")
	}
	if _, err := svc.Sealer(""); err == nil {
		t.Error("a sealer with no purpose was built")
	}
}

func TestSetDisplayName(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()

	for _, name := range []string{"Ada", " Ada Lovelace ", strings.Repeat("é", maxDisplayName+10)} {
		if err := svc.SetDisplayName(ctx, "U1", MechanismOIDC, name); err != nil {
			t.Fatalf("SetDisplayName: %v", err)
		}
	}
	p, err := svc.Profile(ctx, "u1", MechanismOIDC)
	if err != nil {
		t.Fatalf("Profile: %v", err)
	}
	if p.DisplayName != strings.Repeat("é", maxDisplayName) {
		t.Errorf("name is %d bytes", len(p.DisplayName))
	}

	var seen string
	svc.Middleware()(svc.ProfileMiddleware()(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen, _ = DisplayNameFrom(r)
	}))).ServeHTTP(httptest.NewRecorder(), func() *http.Request {
		rec := httptest.NewRecorder()
		if err := svc.Issue(rec, User{Identity: "u1"}); err != nil {
			t.Fatalf("Issue: %v", err)
		}
		return withCookie(responseCookie(t, rec, svc.CookieName()))
	}())
	if seen != p.DisplayName {
		t.Errorf("DisplayNameFrom = %q", seen)
	}
}

func TestDisplayNamesAndProfiles(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	for identity, name := range map[string]string{"u2": "Grace", "u1": "Ada", "u3": ""} {
		if err := svc.SetDisplayName(ctx, identity, MechanismOIDC, name); err != nil {
			t.Fatalf("SetDisplayName: %v", err)
		}
	}
	if err := svc.SetDisplayName(ctx, "local", "database", "Local"); err != nil {
		t.Fatalf("SetDisplayName: %v", err)
	}

	names, err := svc.DisplayNames(ctx, []string{" U1 ", "u2", "u3", "nobody", ""})
	if err != nil {
		t.Fatalf("DisplayNames: %v", err)
	}
	if len(names) != 2 || names["u1"] != "Ada" || names["u2"] != "Grace" {
		t.Errorf("names = %v", names)
	}

	// More identities than one query takes.
	many := make([]string, 2500)
	for i := range many {
		many[i] = "missing"
	}
	many[len(many)-1] = "u1"
	if names, err := svc.DisplayNames(ctx, many); err != nil || names["u1"] != "Ada" {
		t.Errorf("large lookup = %v, %v", names, err)
	}

	page, err := svc.Profiles(ctx, MechanismOIDC, 2, 1)
	if err != nil {
		t.Fatalf("Profiles: %v", err)
	}
	if len(page) != 2 || page[0].Identity != "u2" || page[1].Identity != "u3" {
		t.Errorf("page = %+v", page)
	}
}
