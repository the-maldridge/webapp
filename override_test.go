package webapp

import (
	"context"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/the-maldridge/webapp/theme/builtin"
)

func files(pairs ...string) fstest.MapFS {
	out := fstest.MapFS{}
	for i := 0; i < len(pairs); i += 2 {
		out[pairs[i]] = &fstest.MapFile{Data: []byte(pairs[i+1])}
	}
	return out
}

func init() {
	RegisterTheme(ThemeInfo{
		Name: "overriding", FS: builtin.FS, Static: builtin.Static, Required: builtin.Required,
		Overrides: func() fs.FS {
			return files("pages/a.p2", "theme a", "pages/b.p2", "theme b",
				"pages/gone.p2", "stale", "absent/x.p2", "unused")
		},
	})
}

func TestTemplateOverridePrecedence(t *testing.T) {
	module := files("a.p2", "module a", "b.p2", "module b", "c.p2", "module c",
		"d.p2", `{% include "a.p2" %}`)
	a := newTestApp(t, WithTheme("overriding"), WithTemplates("pages", module),
		WithTemplateOverrides("pages", files("a.p2", "app a")))

	for name, want := range map[string]string{
		"a.p2": "app a", "b.p2": "theme b", "c.p2": "module c",
		// A sibling include from an untouched page reaches the replacement.
		"d.p2": "app a",
	} {
		var got strings.Builder
		err := a.Renderer.Render(context.Background(), &got, "@pages/"+name, nil)
		if err != nil || got.String() != want {
			t.Errorf("%s = %q, %v; want %q", name, got.String(), err, want)
		}
	}
}

func TestTemplateOverrideMistakesStopStartup(t *testing.T) {
	module := files("a.p2", "module a")
	for name, override := range map[string]Option{
		"unknown file":      WithTemplateOverrides("pages", files("typo.p2", "x")),
		"unknown namespace": WithTemplateOverrides("nowhere", files("a.p2", "x")),
		"does not compile":  WithTemplateOverrides("pages", files("a.p2", "{% if %}")),
		"core":              WithTemplateOverrides("core", files("base.p2", "x")),
	} {
		if _, err := newTestAppNoBuild(t, WithTemplates("pages", module), override); err == nil {
			t.Errorf("%s: construction succeeded", name)
		}
	}
}
