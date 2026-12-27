package themetest

import (
	"fmt"
	"io/fs"
	"strings"

	"github.com/the-maldridge/webapp/tmpl"
)

// viewer mirrors the one field of the framework's user that a theme prints.
type viewer struct{ Identity string }

// The probes. The name carries markup so the same render shows whether the
// theme escapes it: it comes from outside the application.
const (
	identityProbe    = "themetest-identity-0190b0c4"
	nameProbe        = `themetest-name <b>probe</b>`
	nameProbeRawTail = `<b>probe</b>`
)

// nameProblems asserts that the theme shows a signed-in person's display name,
// where there is one, and not their identity.
//
// An identity from single sign-on is an opaque string, and a page reading "Sign
// out 0190b0c4-7a1e-..." compiles, renders, and passes every other check. The
// variable to print is displayName|default:user.Identity.
func nameProblems(name string, tree fs.FS) []string {
	reg := tmpl.New()
	if err := reg.Mount(Namespace, tree); err != nil {
		return []string{fmt.Sprintf("theme %q: Mount: %v", name, err)}
	}
	r, err := tmpl.NewRenderer(reg)
	if err != nil {
		return []string{fmt.Sprintf("theme %q: NewRenderer: %v", name, err)}
	}

	pages := []string{"base.p2"}
	if _, err := fs.Stat(tree, "errors/unauthorized.p2"); err == nil {
		pages = append(pages, "errors/unauthorized.p2")
	}

	var problems []string
	for _, page := range pages {
		key := "@" + Namespace + "/" + page
		out, err := r.RenderString(key, map[string]any{
			"isAuthenticated": true,
			"user":            viewer{Identity: identityProbe},
			"displayName":     nameProbe,
		})
		if err != nil {
			problems = append(problems, fmt.Sprintf("theme %q: rendering %s signed in: %v", name, key, err))
			continue
		}
		if strings.Contains(out, identityProbe) {
			problems = append(problems, fmt.Sprintf("theme %q: %s prints user.Identity although there is a "+
				"name to show; use {{ displayName|default:user.Identity }}", name, key))
		}
		if strings.Contains(out, nameProbeRawTail) {
			problems = append(problems, fmt.Sprintf("theme %q: %s renders displayName unescaped, so a name "+
				"can inject markup into the page", name, key))
		}
	}
	return problems
}
