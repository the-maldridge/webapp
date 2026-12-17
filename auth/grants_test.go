package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestEffectiveGroupsUnionsCredentialAndStore(t *testing.T) {
	svc := newTestService(t)
	mustCreateAccount(t, svc, "ada", testPassword)
	mustGrant(t, svc, "ada", "tasks-editors")

	// The credential set stands in for what a file or directory backend
	// reported at login. Those backends hand group names back verbatim, so a
	// name typed lower-case there must still match a rule or a permission
	// spelled upper-case, which is what the database stores.
	credential := map[string]struct{}{"potd-operators": {}}
	got, err := svc.EffectiveGroups(context.Background(), "ada", credential)
	if err != nil {
		t.Fatalf("EffectiveGroups: %v", err)
	}
	for _, want := range []string{"POTD-OPERATORS", "TASKS-EDITORS"} {
		if _, ok := got[want]; !ok {
			t.Errorf("effective groups = %v, want %s present", mapKeys(got), want)
		}
	}
}

func TestEffectiveGroupsBlankIdentityKeepsCredentialGroups(t *testing.T) {
	svc := newTestService(t)

	got, err := svc.EffectiveGroups(context.Background(), "", map[string]struct{}{"ops": {}})
	if err != nil {
		t.Fatalf("EffectiveGroups: %v", err)
	}
	if _, ok := got["OPS"]; !ok {
		t.Errorf("effective groups = %v, want OPS", mapKeys(got))
	}
}

func TestEffectiveGroupsAppliesImplication(t *testing.T) {
	svc := newTestService(t)
	if err := svc.GrantGroupPermission(context.Background(), "potd-operators", "potd:resolve"); err != nil {
		t.Fatalf("GrantGroupPermission: %v", err)
	}

	got, err := svc.EffectiveGroups(context.Background(), "", map[string]struct{}{"POTD-OPERATORS": {}})
	if err != nil {
		t.Fatalf("EffectiveGroups: %v", err)
	}
	if _, ok := got[P("potd", "resolve").String()]; !ok {
		t.Fatalf("effective groups = %v, want POTD:RESOLVE implied by POTD-OPERATORS", mapKeys(got))
	}
	if !holds(got, P("potd", "resolve")) {
		t.Fatal("holds() should accept a set reached through an implication")
	}
}

func TestEffectiveGroupsImplicationIsOneLevelDeep(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()

	// GROUP-A implies TASKS:ADMIN, and TASKS:ADMIN in turn implies
	// BILLING:DELETE. A holder of GROUP-A must get the first and not the
	// second: transitive expansion would let two careless rows hand each
	// other's holders everything both grant.
	if err := svc.GrantGroupPermission(ctx, "group-a", "tasks:admin"); err != nil {
		t.Fatalf("first implication: %v", err)
	}
	if err := svc.GrantGroupPermission(ctx, "tasks:admin", "billing:delete"); err != nil {
		t.Fatalf("second implication: %v", err)
	}

	got, err := svc.EffectiveGroups(ctx, "", map[string]struct{}{"GROUP-A": {}})
	if err != nil {
		t.Fatalf("EffectiveGroups: %v", err)
	}
	if _, ok := got["TASKS:ADMIN"]; !ok {
		t.Fatalf("effective groups = %v, want TASKS:ADMIN", mapKeys(got))
	}
	if _, ok := got["BILLING:DELETE"]; ok {
		t.Fatalf("effective groups = %v, want BILLING:DELETE absent: implication must not recurse", mapKeys(got))
	}
}

func TestGroupPermissionCrud(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()

	if err := svc.GrantGroupPermission(ctx, "potd-operators", "potd:resolve"); err != nil {
		t.Fatalf("grant: %v", err)
	}
	// Granting twice is a no-op, not an error, for the same reason granting a
	// group twice is not: an operator clicking again should not see a failure
	// that looks like the first click was dropped.
	if err := svc.GrantGroupPermission(ctx, "POTD-OPERATORS", "POTD:RESOLVE"); err != nil {
		t.Fatalf("re-grant: %v", err)
	}

	rows, err := svc.ListGroupPermissions(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %+v, want exactly one", rows)
	}
	if rows[0].Name != "POTD-OPERATORS" || rows[0].Perm != "POTD:RESOLVE" {
		t.Errorf("row = %+v, want the canonical spellings of both halves", rows[0])
	}

	if err := svc.RevokeGroupPermission(ctx, "potd-operators", "potd:resolve"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	rows, err = svc.ListGroupPermissions(ctx)
	if err != nil {
		t.Fatalf("list after revoke: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("rows = %+v, want none", rows)
	}
	if err := svc.RevokeGroupPermission(ctx, "potd-operators", "potd:resolve"); err != nil {
		t.Errorf("revoking an absent implication should be a no-op: %v", err)
	}
}

func TestGroupPermissionValidation(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()

	bad := []struct{ group, perm string }{
		{"", "potd:resolve"},
		{"has space", "potd:resolve"},
		{"POTD-OPERATORS", "nocolon"},
		{"POTD-OPERATORS", "potd:"},
		{"POTD-OPERATORS", "a:b:c"},
	}
	for _, tc := range bad {
		if err := svc.GrantGroupPermission(ctx, tc.group, tc.perm); err == nil {
			t.Errorf("GrantGroupPermission(%q, %q) should fail", tc.group, tc.perm)
		}
	}
	rows, err := svc.ListGroupPermissions(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 0 {
		t.Errorf("rows = %+v, want nothing stored for rejected input", rows)
	}
}

func TestImplicationCacheIsInvalidatedByLocalWrite(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()

	if _, err := svc.EffectiveGroups(ctx, "", map[string]struct{}{"POTD-OPERATORS": {}}); err != nil {
		t.Fatalf("first EffectiveGroups: %v", err)
	}
	if err := svc.GrantGroupPermission(ctx, "potd-operators", "potd:resolve"); err != nil {
		t.Fatalf("grant: %v", err)
	}
	got, err := svc.EffectiveGroups(ctx, "", map[string]struct{}{"POTD-OPERATORS": {}})
	if err != nil {
		t.Fatalf("second EffectiveGroups: %v", err)
	}
	if _, ok := got["POTD:RESOLVE"]; !ok {
		t.Fatalf("effective groups = %v, want the new implication visible without waiting for the TTL", mapKeys(got))
	}
}

func TestImplicationCacheExpires(t *testing.T) {
	handle := newTestDB(t)
	watching := newTestServiceOn(t, handle)
	writer := newTestServiceOn(t, handle)
	ctx := context.Background()

	// Both services share a database. The watching one reads the implication
	// table before the other has written to it, so its cache says "nothing is
	// implied" until either this process writes (invalidating outright) or the
	// entry ages out.
	if _, err := watching.EffectiveGroups(ctx, "", map[string]struct{}{"POTD-OPERATORS": {}}); err != nil {
		t.Fatalf("warm the cache: %v", err)
	}
	if err := writer.GrantGroupPermission(ctx, "potd-operators", "potd:resolve"); err != nil {
		t.Fatalf("grant from the other service: %v", err)
	}

	frozen := time.Now().Add(groupGrantTTL / 2)
	watching.now = func() time.Time { return frozen }
	got, err := watching.EffectiveGroups(ctx, "", map[string]struct{}{"POTD-OPERATORS": {}})
	if err != nil {
		t.Fatalf("cached read: %v", err)
	}
	if _, ok := got["POTD:RESOLVE"]; ok {
		t.Fatal("a fresh cache should not have reloaded from the database")
	}

	watching.now = func() time.Time { return frozen.Add(groupGrantTTL) }
	got, err = watching.EffectiveGroups(ctx, "", map[string]struct{}{"POTD-OPERATORS": {}})
	if err != nil {
		t.Fatalf("expired read: %v", err)
	}
	if _, ok := got["POTD:RESOLVE"]; !ok {
		t.Fatalf("effective groups = %v, want the implication visible once the entry aged out", mapKeys(got))
	}
}

func TestRequireAdmitsThroughStoreMembership(t *testing.T) {
	svc := newTestService(t)
	mustCreateAccount(t, svc, "ada", testPassword)

	// The session carries nothing: it was sealed before anybody granted
	// anything. The store says otherwise, and refusing here would make a
	// membership added minutes ago look like it had been ignored.
	mustGrant(t, svc, "ada", "POTD:RESOLVE")

	req := sessionRequest(t, http.MethodGet, "/resolve", User{Identity: "ada"})
	rec := serve(svc.Middleware()(svc.Require(P("potd", "resolve"))(okHandler("ok"))), req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
}

func TestRequireAdmitsThroughImplication(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()

	// This is the case the whole mechanism exists for: an Apache-style group
	// file cannot contain a colon, so POTD:RESOLVE is not grantable there. The
	// operator writes an ordinary group, and the implication table is what
	// makes it mean the permission a route asks for.
	if err := svc.GrantGroupPermission(ctx, "potd-operators", "potd:resolve"); err != nil {
		t.Fatalf("implication: %v", err)
	}

	req := sessionRequest(t, http.MethodGet, "/resolve", User{
		Identity: "ada",
		Groups:   map[string]struct{}{"potd-operators": {}},
	})
	rec := serve(svc.Middleware()(svc.Require(P("potd", "resolve"))(okHandler("ok"))), req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
}

func TestRequireStillRefusesWhenNothingCovers(t *testing.T) {
	svc := newTestService(t)
	captured := &denialCapture{}
	svc.SetDenialHandler(captured.handler())

	req := sessionRequest(t, http.MethodGet, "/resolve", User{
		Identity: "ada",
		Groups:   map[string]struct{}{"potd-operators": {}},
	})
	rec := serve(svc.Middleware()(svc.Require(P("potd", "resolve"))(okHandler("ok"))), req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if len(captured.denials) != 1 {
		t.Fatalf("denials = %+v, want exactly one", captured.denials)
	}
	held := captured.denials[0].HasPerm
	if len(held) != 1 || held[0] != "POTD-OPERATORS" {
		t.Errorf("has = %v, want the effective set the check consulted", held)
	}
}

func TestHasPermCountsImplications(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	mustCreateAccount(t, svc, "ada", testPassword)

	granted, err := svc.HasPerm(ctx, "ada", P("potd", "resolve"))
	if err != nil {
		t.Fatalf("HasPerm: %v", err)
	}
	if granted {
		t.Fatal("a fresh account holds nothing")
	}

	mustGrant(t, svc, "ada", "potd-operators")
	if err := svc.GrantGroupPermission(ctx, "potd-operators", "potd:resolve"); err != nil {
		t.Fatalf("implication: %v", err)
	}

	granted, err = svc.HasPerm(ctx, "ada", P("potd", "resolve"))
	if err != nil {
		t.Fatalf("HasPerm after implying: %v", err)
	}
	if !granted {
		t.Fatal("an implication should satisfy HasPerm, not only the middleware")
	}
}

func TestPermitsRequestReadsThroughTheStore(t *testing.T) {
	svc := newTestService(t)
	mustCreateAccount(t, svc, "ada", testPassword)
	mustGrant(t, svc, "ada", "POTD:RESOLVE")

	req := sessionRequest(t, http.MethodGet, "/resolve", User{Identity: "ada"})
	if !svc.PermitsRequest(req, P("potd", "resolve")) {
		t.Fatal("PermitsRequest should agree with the middleware")
	}
	if svc.PermitsRequest(req, P("potd", "admin")) {
		t.Fatal("a grant for one thing must not satisfy another")
	}
	if !svc.PermitsRequest(req, Perm{}) {
		t.Fatal("the zero permission names no gate")
	}
	if svc.PermitsRequest(httptest.NewRequest(http.MethodGet, "/x", nil), P("potd", "resolve")) {
		t.Fatal("an anonymous request holds nothing")
	}
}

func TestNewPrincipalCannotSignInByPassword(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()

	acct, err := svc.NewPrincipal(ctx, "Terraform")
	if err != nil {
		t.Fatalf("NewPrincipal: %v", err)
	}
	if acct.Identity != "terraform" {
		t.Errorf("identity = %q, want it normalized like every other identity", acct.Identity)
	}
	if acct.PasswordHash != "" {
		t.Error("a principal must not carry a password hash")
	}

	if _, err := svc.Authenticate(ctx, "terraform", ""); err == nil {
		t.Error("an empty password must not authenticate a principal")
	}
	if _, err := svc.Authenticate(ctx, "terraform", testPassword); err == nil {
		t.Error("no password should authenticate a principal")
	}

	if _, err := svc.NewPrincipal(ctx, "terraform"); err == nil {
		t.Error("creating the same principal twice should fail")
	}
	for _, bad := range []string{"", "  ", "has space"} {
		if _, err := svc.NewPrincipal(ctx, bad); err == nil {
			t.Errorf("NewPrincipal(%q) should fail", bad)
		}
	}
}

func TestNewPrincipalCanHoldGrantsAndTokens(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()

	if _, err := svc.NewPrincipal(ctx, "terraform"); err != nil {
		t.Fatalf("NewPrincipal: %v", err)
	}
	if err := svc.Grant(ctx, "terraform", "potd-operators"); err != nil {
		t.Fatalf("Grant: %v", err)
	}
	result, err := svc.NewToken(ctx, "terraform", "ci", 0)
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}

	// The token is the whole credential for a principal, so it has to
	// authenticate as the identity that was granted the group.
	user, err := svc.AuthenticateToken(ctx, result.Token)
	if err != nil {
		t.Fatalf("AuthenticateToken: %v", err)
	}
	if user.Identity != "terraform" {
		t.Fatalf("identity = %q, want terraform", user.Identity)
	}
	if _, ok := user.Groups["POTD-OPERATORS"]; !ok {
		t.Errorf("groups = %v, want the granted group present on the authenticated user", mapKeys(user.Groups))
	}
}

// mapKeys renders a group set for a failure message, sorted enough to read.
func mapKeys(groups map[string]struct{}) []string {
	out := make([]string, 0, len(groups))
	for k := range groups {
		out = append(out, k)
	}
	return out
}

// sessionFor signs in for real, so that the session carries whatever the
// mechanism put in it, and returns a request bearing that session.
func sessionFor(t *testing.T, svc *Service, identity string) *http.Request {
	t.Helper()
	u, err := svc.Authenticate(context.Background(), identity, testPassword)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	return sessionRequest(t, http.MethodGet, "/resolve", u)
}

func TestRevocationAppliesToAnOpenSession(t *testing.T) {
	svc := newTestService(t)
	mustCreateAccount(t, svc, "ada", testPassword)
	mustGrant(t, svc, "ada", "POTD:RESOLVE")
	req := sessionFor(t, svc, "ada")

	guarded := svc.Middleware()(svc.Require(P("potd", "resolve"))(okHandler("ok")))
	if rec := serve(guarded, req); rec.Code != http.StatusOK {
		t.Fatalf("status before revocation = %d, want 200", rec.Code)
	}
	if err := svc.Revoke(context.Background(), "ada", "POTD:RESOLVE"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if rec := serve(guarded, req); rec.Code != http.StatusForbidden {
		t.Fatalf("status after revocation = %d, want 403", rec.Code)
	}

	// Handlers and templates read the request's user directly, without Require.
	serve(svc.Middleware()(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if HasPerm(r, P("potd", "resolve")) || HasGroup(r, "POTD:RESOLVE") {
			t.Error("revoked membership is still visible on the request")
		}
	})), req)
}

func TestSessionGroupReadFailureGrantsNothing(t *testing.T) {
	handle := newTestDB(t)
	svc := newTestServiceOn(t, handle)
	mustCreateAccount(t, svc, "ada", testPassword)
	mustGrant(t, svc, "ada", "POTD:RESOLVE")
	req := sessionFor(t, svc, "ada")

	if err := handle.Raw().Migrator().DropTable(&Group{}); err != nil {
		t.Fatalf("drop: %v", err)
	}

	guarded := svc.Middleware()(svc.Require(P("potd", "resolve"))(okHandler("ok")))
	if rec := serve(guarded, req); rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	login := svc.Middleware()(svc.RequireLogin()(okHandler("ok")))
	if rec := serve(login, req); rec.Code != http.StatusOK {
		t.Fatalf("login-only status = %d, want 200", rec.Code)
	}
}
