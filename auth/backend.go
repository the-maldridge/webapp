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

// backendListLimit is the most group names taken from one mechanism.
const backendListLimit = 5000

// BackendGroupList is the groups one mechanism outside the database holds.
type BackendGroupList struct {
	// Mechanism is the mechanism's name.
	Mechanism string

	// Groups is upper-cased, sorted, and without repeats. A name here is not
	// necessarily one NormalizeGroup accepts: a directory may hold a group
	// whose name contains a space, which cannot be given permissions.
	Groups []string

	// Truncated reports that the mechanism holds more groups than these.
	Truncated bool

	// Err records that the mechanism could not be asked.
	Err error
}

// ListBackendGroups asks every password mechanism other than the database that
// implements authware.GroupLister for the groups it holds, for administrative
// display. Mechanisms that cannot enumerate are left out.
func (s *Service) ListBackendGroups(ctx context.Context) []BackendGroupList {
	var out []BackendGroupList
	for _, m := range s.mechanisms {
		lister, ok := m.(authware.GroupLister)
		if _, database := m.(*dbMechanism); database || !ok {
			continue
		}
		names, truncated, err := lister.ListGroups(ctx, authware.ListQuery{Limit: backendListLimit})
		if err != nil {
			s.logger.WarnContext(ctx, "auth: could not list backend groups",
				"mechanism", m.Name(), "error", err)
			out = append(out, BackendGroupList{Mechanism: m.Name(), Err: err})
			continue
		}
		groups := make([]string, 0, len(names))
		for _, name := range names {
			if name = strings.ToUpper(strings.TrimSpace(name)); name != "" {
				groups = append(groups, name)
			}
		}
		slices.Sort(groups)
		out = append(out, BackendGroupList{Mechanism: m.Name(), Groups: slices.Compact(groups), Truncated: truncated})
	}
	return out
}
