package adminui

import (
	"net/http"
	"slices"
	"strings"

	"github.com/the-maldridge/webapp/auth"
)

// selfRevokeMessage explains a refused change.
const selfRevokeMessage = "That would remove your own CORE:ADMIN. Ask another administrator to do it."

// removal is a change about to be made: memberships taken from one identity,
// and implications dropped from the table.
type removal struct {
	identity     string
	memberships  []string
	implications []auth.GroupGrant
}

// losesAdmin reports whether the change would leave the person making it
// without CORE:ADMIN. It works out what they would hold afterwards, so it
// covers the direct grant, leaving a group that implies it, and removing that
// implication.
func losesAdmin(r *http.Request, svc *auth.Service, change removal) (bool, error) {
	actor := svc.Info(r).User
	stored, err := svc.Groups(r.Context(), actor.Identity)
	if err != nil {
		return false, err
	}
	implications, err := svc.ListGroupPermissions(r.Context())
	if err != nil {
		return false, err
	}
	core := auth.CoreAdmin().String()

	keeps := func(change removal) bool {
		held := map[string]bool{}
		// A database credential's groups are the stored memberships, which
		// are counted below with the change applied. Any other backend's
		// groups are untouched by anything done here.
		if actor.AuthedBy != "database" {
			for name := range actor.Groups {
				held[strings.ToUpper(name)] = true
			}
		}
		self := strings.EqualFold(strings.TrimSpace(change.identity), actor.Identity)
		for name := range stored {
			if !self || !slices.Contains(change.memberships, name) {
				held[name] = true
			}
		}
		if held[core] {
			return true
		}
		for _, row := range implications {
			dropped := slices.ContainsFunc(change.implications, func(d auth.GroupGrant) bool {
				return d.Name == row.Name && d.Perm == row.Perm
			})
			if !dropped && held[row.Name] && row.Perm == core {
				return true
			}
		}
		return false
	}
	return keeps(removal{}) && !keeps(change), nil
}
