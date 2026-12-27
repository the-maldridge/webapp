package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/the-maldridge/webapp/db"
)

func sessionService(t *testing.T, opts ...Option) *Service {
	t.Helper()
	return newTestService(t, append([]Option{WithServerSessions()}, opts...)...)
}

// signIn issues a session and returns its cookie and ID.
func signIn(t *testing.T, svc *Service, identity string) (*http.Cookie, string) {
	t.Helper()

	rec := httptest.NewRecorder()
	id, err := svc.IssueSession(context.Background(), rec, User{Identity: identity})
	if err != nil {
		t.Fatalf("IssueSession(%q): %v", identity, err)
	}
	return responseCookie(t, rec, svc.CookieName()), id
}

func withCookie(c *http.Cookie) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(c)
	return r
}

// status reports what a login-guarded route answers to a cookie.
func status(svc *Service, c *http.Cookie) int {
	h := svc.Middleware()(svc.RequireLogin()(okHandler("in")))
	return serve(h, withCookie(c)).Code
}

func sessionRows(t *testing.T, svc *Service) []ServerSession {
	t.Helper()

	rows, err := db.G[ServerSession](svc.store.d).Find(context.Background())
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	return rows
}

func TestServerSessionIsRecorded(t *testing.T) {
	svc := sessionService(t)
	cookie, id := signIn(t, svc, "  Ada ")

	info := svc.Info(withCookie(cookie))
	if info.Via != ViaSession || info.SessionID != id || id == "" {
		t.Fatalf("info = %+v, want a session with ID %q", info, id)
	}
	rows := sessionRows(t, svc)
	if len(rows) != 1 || rows[0].ID != id || rows[0].Identity != "ada" || rows[0].RevokedAt != nil {
		t.Fatalf("rows = %+v", rows)
	}
}

func TestRevokeSessionEndsOnlyThatSession(t *testing.T) {
	svc := sessionService(t)
	first, firstID := signIn(t, svc, "ada")
	second, _ := signIn(t, svc, "ada")

	if err := svc.RevokeSession(context.Background(), firstID); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	if got := status(svc, first); got != http.StatusUnauthorized {
		t.Errorf("revoked session: status %d, want 401", got)
	}
	if got := status(svc, second); got != http.StatusOK {
		t.Errorf("other session: status %d, want 200", got)
	}
	for _, id := range []string{firstID, "", "unknown"} {
		if err := svc.RevokeSession(context.Background(), id); err != nil {
			t.Errorf("RevokeSession(%q): %v", id, err)
		}
	}
}

func TestRevokeSessionsEndsEverySessionOfOneIdentity(t *testing.T) {
	svc := sessionService(t)
	first, _ := signIn(t, svc, "ada")
	second, _ := signIn(t, svc, "ada")
	other, _ := signIn(t, svc, "grace")

	if err := svc.RevokeSessions(context.Background(), " ADA "); err != nil {
		t.Fatalf("RevokeSessions: %v", err)
	}
	for _, c := range []*http.Cookie{first, second} {
		if got := status(svc, c); got != http.StatusUnauthorized {
			t.Errorf("revoked identity: status %d, want 401", got)
		}
	}
	if got := status(svc, other); got != http.StatusOK {
		t.Errorf("other identity: status %d, want 200", got)
	}

	// Revocation is not a ban.
	again, _ := signIn(t, svc, "ada")
	if got := status(svc, again); got != http.StatusOK {
		t.Errorf("new session after revocation: status %d, want 200", got)
	}
}

func TestLogoutRevokesTheSession(t *testing.T) {
	svc := sessionService(t)
	cookie, _ := signIn(t, svc, "ada")

	r := httptest.NewRequest(http.MethodPost, "/logout", nil)
	r.AddCookie(cookie)
	rec := serve(svc.LogoutHandler("/"), r)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}

	// The point of the feature: a copy of the cookie is now worthless.
	if got := status(svc, cookie); got != http.StatusUnauthorized {
		t.Errorf("replayed cookie: status %d, want 401", got)
	}
}

func TestDisablingAndDeletingAnAccountRevokes(t *testing.T) {
	ctx := context.Background()
	for name, end := range map[string]func(*Service) error{
		"disable": func(s *Service) error { return s.SetDisabled(ctx, "Ada", true) },
		"delete":  func(s *Service) error { return s.DeleteAccount(ctx, "Ada") },
	} {
		t.Run(name, func(t *testing.T) {
			svc := sessionService(t)
			mustCreateAccount(t, svc, "ada", testPassword)
			cookie, _ := signIn(t, svc, "ada")

			if err := end(svc); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if got := status(svc, cookie); got != http.StatusUnauthorized {
				t.Errorf("status %d, want 401", got)
			}
		})
	}
}

func TestEnablingAnAccountDoesNotRevoke(t *testing.T) {
	svc := sessionService(t)
	mustCreateAccount(t, svc, "ada", testPassword)
	cookie, _ := signIn(t, svc, "ada")

	if err := svc.SetDisabled(context.Background(), "ada", false); err != nil {
		t.Fatalf("SetDisabled: %v", err)
	}
	if got := status(svc, cookie); got != http.StatusOK {
		t.Errorf("status %d, want 200", got)
	}
}

func TestEnablingServerSessionsSignsNobodyOut(t *testing.T) {
	handle := newTestDB(t)
	before := newTestServiceOn(t, handle)
	after := newTestServiceOn(t, handle, WithServerSessions())

	cookie, id := signIn(t, before, "ada")
	if id != "" {
		t.Fatalf("a stateless service returned session ID %q", id)
	}
	if rows := sessionRows(t, after); len(rows) != 0 {
		t.Fatalf("a stateless service recorded %+v", rows)
	}
	if got := status(after, cookie); got != http.StatusOK {
		t.Errorf("older cookie: status %d, want 200", got)
	}
}

func TestDisablingServerSessionsDoesNotReviveRevokedOnes(t *testing.T) {
	handle := newTestDB(t)
	with := newTestServiceOn(t, handle, WithServerSessions())
	without := newTestServiceOn(t, handle)

	cookie, id := signIn(t, with, "ada")
	if err := with.RevokeSession(context.Background(), id); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	if got := status(without, cookie); got != http.StatusUnauthorized {
		t.Errorf("status %d, want 401", got)
	}
}

func TestServerSessionRefusedWithoutAMatchingRow(t *testing.T) {
	svc := sessionService(t)
	_, adaID := signIn(t, svc, "ada")
	expires := time.Now().Add(time.Hour)

	for name, s := range map[string]Session{
		"no row":            {Expires: expires, User: User{Identity: "ada"}, ID: "nonsense"},
		"another's session": {Expires: expires, User: User{Identity: "grace"}, ID: adaID},
	} {
		value, err := svc.codec.seal(s)
		if err != nil {
			t.Fatalf("seal: %v", err)
		}
		cookie := &http.Cookie{Name: svc.CookieName(), Value: value}
		if got := status(svc, cookie); got != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401", name, got)
		}
	}
}

func TestUnreadableSessionIsRefused(t *testing.T) {
	svc := sessionService(t)
	cookie, _ := signIn(t, svc, "ada")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	info := svc.Info(withCookie(cookie).WithContext(ctx))
	if info.Via != ViaNone {
		t.Fatalf("a session that could not be checked was accepted: %+v", info)
	}
	if !errors.Is(info.Err, context.Canceled) {
		t.Errorf("Err = %v, want the read failure", info.Err)
	}
}

func TestNoCookieWhenTheSessionCannotBeRecorded(t *testing.T) {
	svc := sessionService(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	rec := httptest.NewRecorder()
	if _, err := svc.IssueSession(ctx, rec, User{Identity: "ada"}); err == nil {
		t.Fatal("IssueSession succeeded without recording the session")
	}
	if got := rec.Header().Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("Set-Cookie = %v, want none", got)
	}
}

func TestLoginHandlerRecordsASession(t *testing.T) {
	svc := sessionService(t)
	mustCreateAccount(t, svc, "ada", testPassword)

	form := url.Values{UsernameField: {"ada"}, PasswordField: {testPassword}}
	r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := serve(svc.LoginHandler(LoginOptions{}), r)

	rows := sessionRows(t, svc)
	if len(rows) != 1 || rows[0].Identity != "ada" || rows[0].AuthedBy != "database" {
		t.Fatalf("status %d, rows = %+v", rec.Code, rows)
	}
}

func TestExpiredSessionRowsArePruned(t *testing.T) {
	svc := sessionService(t)
	now := time.Now()
	svc.now = func() time.Time { return now }

	signIn(t, svc, "ada")
	now = now.Add(svc.SessionLifetime() / 2)
	_, liveID := signIn(t, svc, "grace")
	now = now.Add(svc.SessionLifetime() * 3 / 4)

	if err := svc.PruneSessions(context.Background()); err != nil {
		t.Fatalf("PruneSessions: %v", err)
	}
	if rows := sessionRows(t, svc); len(rows) != 1 || rows[0].ID != liveID {
		t.Fatalf("rows = %+v, want only %q", rows, liveID)
	}

	// Signing in prunes too, so the table is bounded with nobody calling.
	now = now.Add(2 * pruneInterval)
	_, newID := signIn(t, svc, "ada")
	if rows := sessionRows(t, svc); len(rows) != 1 || rows[0].ID != newID {
		t.Fatalf("rows = %+v, want only %q", rows, newID)
	}
}

func TestRevocationNeedsServerSessions(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()

	for name, err := range map[string]error{
		"RevokeSession":  svc.RevokeSession(ctx, "x"),
		"RevokeSessions": svc.RevokeSessions(ctx, "ada"),
		"PruneSessions":  svc.PruneSessions(ctx),
	} {
		if !errors.Is(err, ErrServerSessionsDisabled) {
			t.Errorf("%s = %v, want ErrServerSessionsDisabled", name, err)
		}
	}
}
