package webapp_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/the-maldridge/webapp"
	"github.com/the-maldridge/webapp/auth"
	"github.com/the-maldridge/webapp/themetest"
	"github.com/the-maldridge/webapp/webapptest"
)

// flashApp is an application whose POST /save sets a flash and redirects,
// and whose GET /page renders through the theme's base layout.
func flashApp(t *testing.T) *webapptest.App {
	t.Helper()
	a := webapptest.NewApp(t, webapp.WithTemplates("app", fstest.MapFS{
		"page.p2": {Data: []byte(`{% extends "@core/base.p2" %}{% block content %}<p>page</p>{% endblock %}`)},
	}))
	a.InstallAuth()
	a.Route("/", func(r webapp.Router) {
		r.Get("/page", func(w http.ResponseWriter, req *http.Request) {
			a.View(w, req, "@app/page.p2", nil)
		})
		r.Post("/save", func(w http.ResponseWriter, req *http.Request) {
			if err := a.Flash(w, auth.FlashSuccess, req.FormValue("msg")); err != nil {
				t.Errorf("Flash: %v", err)
			}
			a.SeeOther(w, req, "/page")
		})
	})
	return a
}

func TestFlashShowsOnceAfterARedirect(t *testing.T) {
	a := flashApp(t)

	resp := a.PostForm("/save", "msg=Saved+%3Cb%3Eit%3C%2Fb%3E")
	if webapptest.Body(t, resp); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("save = %d", resp.StatusCode)
	}
	first := webapptest.Body(t, a.Get("/page"))
	if !strings.Contains(first, `class="flash flash-success"`) || !strings.Contains(first, "Saved &lt;b&gt;it&lt;/b&gt;") {
		t.Fatalf("the page after the redirect lacks the escaped flash:\n%s", first)
	}
	if second := webapptest.Body(t, a.Get("/page")); strings.Contains(second, "Saved") {
		t.Error("the flash showed a second time")
	}
}

func TestFlashIgnoresForgedAndDuplicateCookies(t *testing.T) {
	a := flashApp(t)
	name := a.Auth.FlashName()

	for label, cookies := range map[string][]*http.Cookie{
		"forged":    {{Name: name, Value: "bm90IHNlYWxlZA"}},
		"duplicate": {{Name: name, Value: "x"}, {Name: name, Value: "y"}},
	} {
		req, err := http.NewRequest(http.MethodGet, "/page", nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cookies {
			req.AddCookie(c)
		}
		resp := a.Do(req)
		body := webapptest.Body(t, resp)
		if resp.StatusCode != http.StatusOK || strings.Contains(body, `class="flash`) {
			t.Errorf("%s: %d, flash shown", label, resp.StatusCode)
		}
		cleared := false
		for _, c := range resp.Cookies() {
			cleared = cleared || (c.Name == name && c.MaxAge < 0)
		}
		if !cleared {
			t.Errorf("%s: the bad cookie was not cleared", label)
		}
	}
}

func TestFlashValidates(t *testing.T) {
	a := flashApp(t)
	rec := httptest.NewRecorder()
	for _, c := range []struct{ kind, msg string }{
		{"shout", "hi"},
		{auth.FlashInfo, ""},
		{auth.FlashInfo, strings.Repeat("x", auth.MaxFlashBytes+1)},
	} {
		if err := a.Flash(rec, c.kind, c.msg); !errors.Is(err, auth.ErrFlashInvalid) {
			t.Errorf("Flash(%q, %d bytes) = %v, want ErrFlashInvalid", c.kind, len(c.msg), err)
		}
	}

	bare := webapptest.NewApp(t)
	if err := bare.Flash(rec, auth.FlashInfo, "hi"); err == nil {
		t.Error("Flash without authentication installed did not fail")
	}
}

// TestThemetestFlashMatchesAuth keeps themetest's copy of the flash in step with
// the real one. themetest cannot import auth, so it renders a theme with a
// mirror; a field renamed here and not there would let a theme pass the check
// while reading a name the framework no longer sets.
func TestThemetestFlashMatchesAuth(t *testing.T) {
	mirror, real := reflect.TypeOf(themetest.Flash{}), reflect.TypeOf(auth.Flash{})
	for i := range mirror.NumField() {
		f := mirror.Field(i)
		got, ok := real.FieldByName(f.Name)
		if !ok {
			t.Errorf("themetest.Flash has %s, which auth.Flash does not", f.Name)
			continue
		}
		if got.Type != f.Type {
			t.Errorf("themetest.Flash.%s is %v, auth.Flash.%s is %v", f.Name, f.Type, f.Name, got.Type)
		}
	}

	kinds := []string{auth.FlashInfo, auth.FlashSuccess, auth.FlashWarning, auth.FlashError}
	if !slices.Equal(themetest.FlashKinds, kinds) {
		t.Errorf("themetest.FlashKinds = %v, auth's kinds are %v", themetest.FlashKinds, kinds)
	}
}

// TestThemetestSignInLinkMatches keeps the other mirror in step.
func TestThemetestSignInLinkMatches(t *testing.T) {
	if !reflect.TypeOf(themetest.SignInLink{}).ConvertibleTo(reflect.TypeOf(webapp.SignInLink{})) {
		t.Error("themetest.SignInLink and webapp.SignInLink differ")
	}
}
