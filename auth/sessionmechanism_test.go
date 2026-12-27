package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// issued returns a request carrying a session issued under a mechanism name,
// with a group sealed into it that the store does not hold.
func issued(t *testing.T, svc *Service, identity, authedBy string) *http.Request {
	t.Helper()

	rec := httptest.NewRecorder()
	u := User{Identity: identity, AuthedBy: authedBy, Groups: map[string]struct{}{"SEALED": {}}}
	if _, err := svc.IssueSession(context.Background(), rec, u); err != nil {
		t.Fatalf("IssueSession: %v", err)
	}
	return withCookie(responseCookie(t, rec, svc.CookieName()))
}

func TestSessionMechanismReadsGroupsFromTheStore(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t, WithSessionMechanism("local"))
	if err := svc.Grant(ctx, "ada", "STAFF"); err != nil {
		t.Fatalf("Grant: %v", err)
	}
	r := issued(t, svc, "ada", "local")

	groups := svc.Info(r).User.Groups
	if _, ok := groups["STAFF"]; !ok {
		t.Errorf("groups %v lack the grant held in the store", groups)
	}
	if _, ok := groups["SEALED"]; ok {
		t.Errorf("groups %v include one only the cookie claims", groups)
	}

	if err := svc.Revoke(ctx, "ada", "STAFF"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if groups := svc.Info(r).User.Groups; len(groups) != 0 {
		t.Errorf("after revocation the session still holds %v", groups)
	}
}

func TestUndeclaredSessionKeepsItsSealedGroups(t *testing.T) {
	svc := newTestService(t)
	groups := svc.Info(issued(t, svc, "ada", "local")).User.Groups
	if _, ok := groups["SEALED"]; !ok {
		t.Errorf("groups %v lack the sealed one", groups)
	}
}

func TestSessionMechanismNamesThatAreRefused(t *testing.T) {
	d := newTestService(t).store.d
	for _, name := range []string{"", "database", MechanismOIDC} {
		if _, err := New(d, WithSessionMechanism(name)); err == nil {
			t.Errorf("WithSessionMechanism(%q) was accepted", name)
		}
	}
}
