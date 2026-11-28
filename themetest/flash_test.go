package themetest

import (
	"strings"
	"testing"
	"testing/fstest"
)

// layout wraps a flash fragment in a minimal base layout, the only template the
// flash check renders.
func layout(flash string) fstest.MapFS {
	return fstest.MapFS{
		"base.p2": {Data: []byte("<main>" + flash + "{% block content %}{% endblock %}</main>")},
	}
}

func TestFlashCheck(t *testing.T) {
	for _, tc := range []struct {
		name string
		tree fstest.MapFS
		// want is a fragment of each problem expected, in order; nil means
		// the layout passes.
		want []string
	}{
		{
			name: "class per kind",
			tree: layout(`{% if flash %}<p class="flash-{{ flash.Kind }}">{{ flash.Message }}</p>{% endif %}`),
		},
		{
			name: "branch per kind",
			tree: layout(`{% if flash %}<p class="{% if flash.Kind == "error" %}bad{% elif flash.Kind == "warning" %}warn` +
				`{% elif flash.Kind == "success" %}good{% else %}note{% endif %}">{{ flash.Message }}</p>{% endif %}`),
		},
		{
			name: "absent",
			tree: layout(``),
			want: []string{"does not render flash.Message (kinds: info, success, warning, error)"},
		},
		{
			name: "only for errors",
			tree: layout(`{% if flash.Kind == "error" %}<p>{{ flash.Message }}</p>{% endif %}`),
			want: []string{"does not render flash.Message (kinds: info, success, warning)"},
		},
		{
			name: "marked safe",
			tree: layout(`{% if flash %}<p class="flash-{{ flash.Kind }}">{{ flash.Message|safe }}</p>{% endif %}`),
			want: []string{"renders flash.Message unescaped (kinds: info, success, warning, error)"},
		},
		{
			name: "kind ignored",
			tree: layout(`{% if flash %}<p>{{ flash.Message }}</p>{% endif %}`),
			want: []string{"renders every flash kind identically"},
		},
		{
			name: "no base layout",
			tree: fstest.MapFS{"login.p2": {Data: []byte(`login`)}},
			want: []string{"rendering @core/base.p2 with no flash"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := flashProblems("probe", tc.tree)
			if len(got) != len(tc.want) {
				t.Fatalf("got %d problems, want %d:\n%s", len(got), len(tc.want), strings.Join(got, "\n"))
			}
			for i, want := range tc.want {
				if !strings.Contains(got[i], want) {
					t.Errorf("problem %d = %q, want it to contain %q", i, got[i], want)
				}
				if !strings.HasPrefix(got[i], `theme "probe": `) {
					t.Errorf("problem %d = %q does not name the theme", i, got[i])
				}
			}
		})
	}
}
