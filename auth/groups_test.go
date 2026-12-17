package auth

import (
	"context"
	"slices"
	"testing"
)

func TestListGroupsAndMembers(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	mustGrant(t, svc, "grace", "staff")
	mustGrant(t, svc, "ada", "staff")
	mustGrant(t, svc, "ada", "potd:resolve") // a direct grant, not a group
	if err := svc.GrantGroupPermission(ctx, "operators", "potd:resolve"); err != nil {
		t.Fatalf("implication: %v", err)
	}

	groups, err := svc.ListGroups(ctx)
	if err != nil || !slices.Equal(groups, []string{"OPERATORS", "STAFF"}) {
		t.Errorf("ListGroups = %v, %v; want [OPERATORS STAFF]", groups, err)
	}
	members, err := svc.GroupMembers(ctx, "staff")
	if err != nil || !slices.Equal(members, []string{"ada", "grace"}) {
		t.Errorf("GroupMembers = %v, %v; want [ada grace]", members, err)
	}
}
