package auth

import (
	"context"
	"slices"
	"strings"

	"github.com/the-maldridge/webapp/db"
)

// ListGroups returns the names of the groups the database knows about, sorted.
//
// A group has no table of its own. It exists by having a member or an
// implication, so this is the union of both. Memberships spelled MODULE:GRANT
// are direct permission grants rather than groups and are left out unless they
// also carry an implication. Groups held only in a mechanism's backend, such as
// an .htgroup file, are not listed; see ListBackendGroups.
func (s *Service) ListGroups(ctx context.Context) ([]string, error) {
	members, err := db.G[Group](s.store.d).Find(ctx)
	if err != nil {
		return nil, err
	}
	implications, err := s.store.listImplications(ctx)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, row := range members {
		if !strings.Contains(row.Name, ":") {
			names = append(names, strings.ToUpper(row.Name))
		}
	}
	for _, row := range implications {
		names = append(names, strings.ToUpper(row.Name))
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}

// GroupMembers returns the identities the database records in a group, sorted.
func (s *Service) GroupMembers(ctx context.Context, group string) ([]string, error) {
	name, err := normalizeGroup(group)
	if err != nil {
		return nil, err
	}
	rows, err := db.G[Group](s.store.d).Where("name = ?", name).Order("identity ASC").Find(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(rows))
	for _, row := range rows {
		out = append(out, row.Identity)
	}
	return out, nil
}
