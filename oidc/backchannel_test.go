package oidc_test

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/the-maldridge/webapp/oidc"
	"github.com/the-maldridge/webapp/oidc/oidctest"
)

// signedIn is a fixture with a browser signed in as ada, and the address the
// provider reaches the application at.
func signedIn(t *testing.T) (*fixture, string) {
	t.Helper()

	f := newFixture(t)
	f.provider.SignIn(f.app, "/private")
	f.wantStatus(t, f.app.Get("/private"), http.StatusOK)
	return f, f.app.Serve()
}

// notify posts a logout token as a provider does: with no cookie and no CSRF
// token.
func notify(t *testing.T, base, token string) int {
	t.Helper()

	resp, err := http.PostForm(base+oidc.BackChannelLogoutPath, url.Values{"logout_token": {token}})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestLogoutNoticeEndsTheSession(t *testing.T) {
	for name, who := range map[string]oidctest.User{
		"by session":         {SessionID: ada.SessionID},
		"by session and sub": ada,
		"by subject":         {Subject: ada.Subject},
	} {
		t.Run(name, func(t *testing.T) {
			f, base := signedIn(t)
			if got := notify(t, base, f.provider.LogoutToken("tasks", who)); got != http.StatusOK {
				t.Fatalf("notice answered %d", got)
			}
			f.wantSignedOut(t)
		})
	}
}

func TestLogoutNoticeForSomeoneElseLeavesTheSession(t *testing.T) {
	f, base := signedIn(t)
	for _, who := range []oidctest.User{
		{SessionID: "another-session"},
		{Subject: "another-person"},
		{Subject: "another-person", SessionID: ada.SessionID},
	} {
		if got := notify(t, base, f.provider.LogoutToken("tasks", who)); got != http.StatusOK {
			t.Errorf("%+v answered %d", who, got)
		}
	}
	f.wantStatus(t, f.app.Get("/private"), http.StatusOK)
}

func TestBadLogoutNoticeIsRefused(t *testing.T) {
	f, base := signedIn(t)
	other := oidctest.New(t)
	old := time.Now().Add(-time.Hour).Unix()

	set := func(key string, value any) func(map[string]any) {
		return func(c map[string]any) { c[key] = value }
	}
	drop := func(keys ...string) func(map[string]any) {
		return func(c map[string]any) {
			for _, k := range keys {
				delete(c, k)
			}
		}
	}
	token := func(edit func(map[string]any)) string { return f.provider.LogoutToken("tasks", ada, edit) }

	for name, bad := range map[string]string{
		"nothing":        "",
		"not a token":    "a.b.c",
		"another's key":  other.LogoutToken("tasks", ada, set("iss", f.provider.Issuer())),
		"another issuer": token(set("iss", "https://elsewhere.example.org")),
		"another client": f.provider.LogoutToken("hubs", ada),
		"old":            token(set("iat", old)),
		"expired":        token(set("exp", old)),
		"no expiry":      token(drop("exp")),
		"a nonce":        token(set("nonce", "n")),
		"a null nonce":   token(set("nonce", nil)),
		"no event":       token(drop("events")),
		"a null event":   token(set("events", map[string]any{"http://schemas.openid.net/event/backchannel-logout": nil})),
		"names nobody":   token(drop("sub", "sid")),
	} {
		if got := notify(t, base, bad); got != http.StatusBadRequest {
			t.Errorf("%s: answered %d, want 400", name, got)
		}
	}
	f.wantStatus(t, f.app.Get("/private"), http.StatusOK)
}
