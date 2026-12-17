package auth

import (
	"context"
	"errors"
	"os/user"
	"slices"
	"strings"

	"github.com/the-maldridge/authware"
)

// BackendGroups is what one mechanism outside the database reports for an
// identity.
type BackendGroups struct {
	// Mechanism is the mechanism's name.
	Mechanism string

	// Groups is nil when Err is set.
	Groups map[string]struct{}

	// Err records that the mechanism could not be asked. It is nil when the
	// mechanism simply does not know the identity.
	Err error
}

// BackendGroups asks every password mechanism other than the database which
// groups it holds for an identity, for administrative display.
//
// It is not an authorization answer. A session carries the groups of the one
// mechanism that authenticated it, and a bearer token carries none of these.
// Mechanisms that report nothing are left out.
func (s *Service) BackendGroups(ctx context.Context, identity string) []BackendGroups {
	identity = normalizeIdentity(identity)
	var out []BackendGroups
	for _, m := range s.mechanisms {
		if _, ok := m.(*dbMechanism); ok {
			continue
		}
		groups, err := m.UserGroups(ctx, identity)
		// PAM reports a name the system has never heard of this way.
		var unknown user.UnknownUserError
		switch {
		case err != nil && (expectedRejection(err) || errors.As(err, &unknown)):
		case err != nil:
			s.logger.WarnContext(ctx, "auth: could not read backend groups",
				"mechanism", m.Name(), "identity", identity, "error", err)
			out = append(out, BackendGroups{Mechanism: m.Name(), Err: err})
		case len(groups) > 0:
			out = append(out, BackendGroups{Mechanism: m.Name(), Groups: groups})
		}
	}
	return out
}

// backendListLimit is the most names taken from one mechanism.
const backendListLimit = 5000

// BackendListing is the users or groups one mechanism outside the database
// holds.
type BackendListing struct {
	// Mechanism is the mechanism's name.
	Mechanism string

	// Names is normalized the way the framework compares it (users
	// lower-cased, groups upper-cased), sorted, and without repeats. A group
	// name here is not necessarily one NormalizeGroup accepts: a directory
	// may hold a name with a space in it, which cannot be given permissions.
	Names []string

	// Truncated reports that the mechanism holds more than these.
	Truncated bool

	// Unsupported reports that the mechanism cannot enumerate, so there may
	// be names nothing here shows.
	Unsupported bool

	// Err records that the mechanism could not be asked.
	Err error
}

// ListBackendUsers asks every mechanism other than the database (password,
// token, and certificate) for the users it holds, for administrative display.
// One that does not implement authware.UserLister is reported as Unsupported.
func (s *Service) ListBackendUsers(ctx context.Context) []BackendListing {
	var all []named
	for _, m := range s.mechanisms {
		all = append(all, m)
	}
	for _, m := range s.tokenMechanisms {
		all = append(all, m)
	}
	for _, m := range s.certMechanisms {
		all = append(all, m)
	}
	return s.listBackends(ctx, "users", all, normalizeIdentity, func(m named) listFunc {
		if l, ok := m.(authware.UserLister); ok {
			return l.ListUsers
		}
		return nil
	})
}

// ListBackendGroups is ListBackendUsers for groups, asking the password
// mechanisms for authware.GroupLister.
func (s *Service) ListBackendGroups(ctx context.Context) []BackendListing {
	var all []named
	for _, m := range s.mechanisms {
		all = append(all, m)
	}
	upper := func(name string) string { return strings.ToUpper(strings.TrimSpace(name)) }
	return s.listBackends(ctx, "groups", all, upper, func(m named) listFunc {
		if l, ok := m.(authware.GroupLister); ok {
			return l.ListGroups
		}
		return nil
	})
}

// named is what every kind of mechanism has.
type named interface{ Name() string }

// listFunc is the shape of both of authware's listing methods.
type listFunc func(context.Context, authware.ListQuery) ([]string, bool, error)

// listBackends lists from each mechanism once, however many chains it is in.
func (s *Service) listBackends(ctx context.Context, what string, mechanisms []named,
	normalize func(string) string, lister func(named) listFunc,
) []BackendListing {
	var out []BackendListing
	seen := map[string]bool{}
	for _, m := range mechanisms {
		if _, database := m.(*dbMechanism); database || seen[m.Name()] {
			continue
		}
		seen[m.Name()] = true
		list := lister(m)
		if list == nil {
			out = append(out, BackendListing{Mechanism: m.Name(), Unsupported: true})
			continue
		}
		found, truncated, err := list(ctx, authware.ListQuery{Limit: backendListLimit})
		if err != nil {
			s.logger.WarnContext(ctx, "auth: could not list backend "+what,
				"mechanism", m.Name(), "error", err)
			out = append(out, BackendListing{Mechanism: m.Name(), Err: err})
			continue
		}
		names := make([]string, 0, len(found))
		for _, name := range found {
			if name = normalize(name); name != "" {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		out = append(out, BackendListing{Mechanism: m.Name(), Names: slices.Compact(names), Truncated: truncated})
	}
	return out
}
