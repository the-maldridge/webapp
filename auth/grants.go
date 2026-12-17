package auth

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/the-maldridge/webapp/db"
	"gorm.io/gorm/clause"
)

// groupGrantTTL bounds how long the group-to-permission implication table may
// be served from cache.
//
// The table is small, rarely written, and read on only part of the deny path,
// so the cache exists to keep a busy deployment from hammering the database
// rather than to make the read cheap in the first place. A minute is short
// enough that an administrator granting an implication notices it work almost
// immediately and long enough that the query disappears from profiles. Writes
// from this process invalidate the cache outright, so the TTL only governs
// changes made by another process sharing the database.
const groupGrantTTL = time.Minute

// GrantGroupPermission records that holding group satisfies perm.
//
// Both halves are validated before anything is written: the group through the
// same normalization memberships use, the permission through ParsePerm. A
// mis-typed implication is worse than a missing one, because it looks
// configured and silently matches nothing.
func (s *Service) GrantGroupPermission(ctx context.Context, group, perm string) error {
	name, err := normalizeGroup(group)
	if err != nil {
		return err
	}
	p, err := ParsePerm(perm)
	if err != nil {
		return err
	}
	if err := s.store.grantImplication(ctx, name, p.String()); err != nil {
		return err
	}
	s.invalidateImplications()
	return nil
}

// RevokeGroupPermission removes an implication. Revoking one that is not
// there is not an error, for the same reason revoking an unheld group is not:
// the intent is already satisfied.
func (s *Service) RevokeGroupPermission(ctx context.Context, group, perm string) error {
	name, err := normalizeGroup(group)
	if err != nil {
		return err
	}
	p, err := ParsePerm(perm)
	if err != nil {
		return err
	}
	if err := s.store.revokeImplication(ctx, name, p.String()); err != nil {
		return err
	}
	s.invalidateImplications()
	return nil
}

// ListGroupPermissions returns every implication, oldest first.
//
// It returns rows rather than a nested map because the only caller so far is
// an administrative screen that renders a table, and because a flattened row
// keeps the group and the permission it implies visible next to each other,
// which is the thing an auditor is checking.
func (s *Service) ListGroupPermissions(ctx context.Context) ([]GroupGrant, error) {
	return s.store.listImplications(ctx)
}

// EffectiveGroups returns everything an identity holds that can satisfy a
// permission: the groups presented by whatever authenticated the request, the
// groups recorded in the database for that identity, and the permissions the
// implication table derives from either.
//
// The credential set is a parameter rather than looked up because it belongs
// to the request, not to the identity: the same person can arrive through
// LDAP, where the directory supplied groups, or through a bearer token, where
// nobody did. Upper-casing happens here so that a file backend reporting
// "potd-operators" verbatim and a database row storing "POTD-OPERATORS"
// resolve to the same thing; the two sources genuinely disagree about case,
// and a comparison that ignored that would deny people who hold what is asked
// for.
//
// Implication is one level deep, deliberately. Expanding transitively would
// let a pair of careless rows hand each other's holders everything both grant,
// and it would make "can this person do X" a graph traversal instead of a set
// lookup. A permission implied from a group is added as its canonical text,
// which is exactly what holds matches on.
//
// A database error is returned rather than swallowed into an empty set. The
// callers use this on the path where the session's own groups already failed,
// so failing quietly here would mean a database hiccup shows a permitted
// person a 403 with nothing in the response to explain it.
func (s *Service) EffectiveGroups(ctx context.Context, identity string, credential map[string]struct{}) (map[string]struct{}, error) {
	out := make(map[string]struct{}, len(credential)+8)
	for name := range credential {
		normalized := strings.ToUpper(strings.TrimSpace(name))
		if normalized == "" {
			continue
		}
		out[normalized] = struct{}{}
	}
	if identity != "" {
		stored, err := s.store.groups(ctx, normalizeIdentity(identity))
		if err != nil {
			return nil, err
		}
		for name := range stored {
			out[name] = struct{}{}
		}
	}
	table, err := s.implicationSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	// Snapshot the group names before adding to the map: ranging over a map
	// while writing to it is defined but reads badly, and the one-level rule
	// says implied permissions must not themselves be expanded.
	names := make([]string, 0, len(out))
	for name := range out {
		names = append(names, name)
	}
	for _, name := range names {
		for _, p := range table.byGroup[name] {
			out[p.String()] = struct{}{}
		}
	}
	return out, nil
}

// PermitsRequest reports whether the identity authenticated on r satisfies p,
// counting everything EffectiveGroups returns and not only what the session
// carries.
//
// This is the request-scoped counterpart to the package-level HasPerm, which
// reads only what the request carries and therefore cannot see an implication
// table entry, or a database membership of someone signed in through another
// backend. Use it where a wrong "no"
// is confusing rather than safe: hiding a navigation link an authorized
// person could use is the classic case, because the route behind the link
// works and the person cannot tell why the menu disagrees with reality.
//
// It checks the cheap answer first and only touches the database to say yes,
// so a warm session costs nothing extra. A database failure reports false,
// which is the direction an authorization helper must fail in; the failure
// itself is logged.
func (s *Service) PermitsRequest(r *http.Request, p Perm) bool {
	if p.Module == "" && p.Grant == "" {
		return true
	}
	info := s.Info(r)
	if info.Via == ViaNone || info.User.Identity == "" {
		return false
	}
	if holds(info.User.Groups, p) {
		return true
	}
	effective, err := s.EffectiveGroups(r.Context(), info.User.Identity, info.User.Groups)
	if err != nil {
		s.logger.Error("permission check could not read effective groups",
			"identity", info.User.Identity, "perm", p.String(), "error", err)
		return false
	}
	return holds(effective, p)
}

// implicationTable is a cached read of auth_group_grants, grouped by group.
type implicationTable struct {
	byGroup map[string][]Perm
	expires time.Time
}

// implicationSnapshot returns the cached implication table, reloading it when
// it is absent or stale.
//
// The double-check around the load exists so that an expired cache under
// concurrent load costs one query rather than one per in-flight request; the
// atomic pointer means the common case, a warm cache, takes no lock at all.
func (s *Service) implicationSnapshot(ctx context.Context) (*implicationTable, error) {
	if table := s.implications.Load(); table != nil && s.now().Before(table.expires) {
		return table, nil
	}
	s.implicationMu.Lock()
	defer s.implicationMu.Unlock()
	if table := s.implications.Load(); table != nil && s.now().Before(table.expires) {
		return table, nil
	}
	rows, err := s.store.listImplications(ctx)
	if err != nil {
		return nil, err
	}
	table := &implicationTable{
		byGroup: make(map[string][]Perm, len(rows)),
		expires: s.now().Add(groupGrantTTL),
	}
	for _, row := range rows {
		p, err := ParsePerm(row.Perm)
		if err != nil {
			// A row written before validation tightened, or written straight
			// into the database, cannot imply anything. Skipping it keeps the
			// rest of the table working and denies rather than grants, which
			// is the direction worth erring in.
			s.logger.Warn("ignoring unusable group permission implication",
				"group", row.Name, "perm", row.Perm, "error", err)
			continue
		}
		table.byGroup[strings.ToUpper(row.Name)] = append(table.byGroup[strings.ToUpper(row.Name)], p)
	}
	s.implications.Store(table)
	return table, nil
}

// invalidateImplications drops the cached table so the next read reloads it.
//
// Only this process's cache is dropped. Another process sharing the database
// finds out when its entry ages out, which is the honest bound the TTL
// documents.
func (s *Service) invalidateImplications() {
	s.implications.Store(nil)
}

// grantImplication inserts an implication, idempotently.
func (st *store) grantImplication(ctx context.Context, name, perm string) error {
	err := db.G[GroupGrant](st.d, clause.OnConflict{DoNothing: true}).Create(ctx, &GroupGrant{
		Name: name,
		Perm: perm,
	})
	if isUniqueViolation(err) {
		return nil
	}
	return err
}

// revokeImplication deletes an implication.
func (st *store) revokeImplication(ctx context.Context, name, perm string) error {
	_, err := db.G[GroupGrant](st.d).
		Where("name = ? AND perm = ?", name, perm).
		Delete(ctx)
	return err
}

// listImplications returns every implication, oldest first.
func (st *store) listImplications(ctx context.Context) ([]GroupGrant, error) {
	return db.G[GroupGrant](st.d).Order("name asc, perm asc").Find(ctx)
}
