package themetest

import (
	"strings"
	"testing"
)

func TestNameCheck(t *testing.T) {
	for _, tc := range []struct {
		name, layout, want string
	}{
		{name: "prefers the name", layout: `{{ displayName|default:user.Identity }}`},
		{name: "shows nobody", layout: `hello`},
		{name: "prints the identity", layout: `{{ user.Identity }}`, want: "prints user.Identity"},
		{name: "unescaped", layout: `{{ displayName|safe }}`, want: "unescaped"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := strings.Join(nameProblems("x", layout(tc.layout)), "\n")
			if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
				t.Errorf("problems = %q, want %q", got, tc.want)
			}
		})
	}
}
