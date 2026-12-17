package adminuitest

import (
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/the-maldridge/webapp"
	"github.com/the-maldridge/webapp/theme/builtin"
)

func init() {
	webapp.RegisterTheme(webapp.ThemeInfo{
		Name: "stale", FS: builtin.FS, Static: builtin.Static, Required: builtin.Required,
		// A groups page written before the module had a form on it.
		Overrides: func() fs.FS {
			return fstest.MapFS{"adminui/groups.p2": {Data: []byte(
				`{% extends "@core/base.p2" %}{% block content %}<p>old</p>{% endblock %}`)}}
		},
	})
}

// The check has to notice what it exists to notice.
func TestCheckSeesAMissingForm(t *testing.T) {
	want, got := render(t, webapp.BuiltinThemeName), render(t, "stale")
	var lost []string
	for i := range want {
		lost = append(lost, missing(want[i].items, got[i].items)...)
	}
	if joined := strings.Join(lost, "\n"); !strings.Contains(joined, "form GET /ui/admin/group") ||
		!strings.Contains(joined, "link /ui/admin/group?name=STAFF") {
		t.Errorf("a stale page was not noticed:\n%s", joined)
	}
}

func TestDefaultPagesMatchThemselves(t *testing.T) {
	Check(t, webapp.BuiltinThemeName)
}
