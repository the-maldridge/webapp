package auth

import (
	"context"
	"errors"
	"os/user"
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
