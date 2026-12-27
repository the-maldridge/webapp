package themetest

import (
	"fmt"
	"io/fs"
	"strings"

	"github.com/the-maldridge/webapp/tmpl"
)

// SignInLink mirrors webapp.SignInLink, for the reason Flash is a mirror.
type SignInLink struct {
	Label string
	Href  string
}

// signInProblems asserts that the sign-in page shows what an application asks
// for beyond a username and password.
//
// A theme that drops one of these renders a page that looks complete, on which
// somebody who signs in with an external provider, or has forgotten their
// password, has no way forward.
func signInProblems(name string, tree fs.FS) []string {
	reg := tmpl.New()
	if err := reg.Mount(Namespace, tree); err != nil {
		return []string{fmt.Sprintf("theme %q: Mount: %v", name, err)}
	}
	r, err := tmpl.NewRenderer(reg)
	if err != nil {
		return []string{fmt.Sprintf("theme %q: NewRenderer: %v", name, err)}
	}
	key := "@" + Namespace + "/login.p2"
	out, err := r.RenderString(key, map[string]any{
		"usernameLabel":   "themetest-label <b>probe</b>",
		"signInProviders": []SignInLink{{Label: "themetest-provider <b>probe</b>", Href: "/themetest-provider"}},
		"signInLinks":     []SignInLink{{Label: "themetest-link <b>probe</b>", Href: "/themetest-link"}},
	})
	if err != nil {
		return []string{fmt.Sprintf("theme %q: rendering %s: %v", name, key, err)}
	}

	var problems []string
	for _, want := range []struct{ variable, text string }{
		{"usernameLabel", "themetest-label"},
		{"signInProviders", "themetest-provider"},
		{"signInProviders", `href="/themetest-provider"`},
		{"signInLinks", "themetest-link"},
		{"signInLinks", `href="/themetest-link"`},
	} {
		if !strings.Contains(out, want.text) {
			problems = append(problems, fmt.Sprintf("theme %q: %s does not render %s (no %s in the page)",
				name, key, want.variable, want.text))
		}
	}
	if strings.Contains(out, "<b>probe</b>") {
		problems = append(problems, fmt.Sprintf("theme %q: %s renders a sign-in label unescaped", name, key))
	}
	return problems
}
