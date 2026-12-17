package auth

import (
	"context"
	"errors"
	"os/user"
	"testing"
)

type groupsOnly struct {
	name string
	err  error
}

func (g groupsOnly) Name() string                                         { return g.name }
func (groupsOnly) AuthUserPassword(context.Context, string, string) error { return ErrBadCredential }
func (g groupsOnly) UserGroups(context.Context, string) (map[string]struct{}, error) {
	return nil, g.err
}

func TestBackendGroupsIgnoresUnknownNames(t *testing.T) {
	svc := newTestService(t,
		WithMechanism(groupsOnly{"pam", user.UnknownUserError("ada")}),
		WithMechanism(groupsOnly{"ldap", errors.New("down")}))

	got := svc.BackendGroups(context.Background(), "ada")
	if len(got) != 1 || got[0].Mechanism != "ldap" || got[0].Err == nil {
		t.Errorf("BackendGroups = %+v, want only the failing ldap", got)
	}
}
