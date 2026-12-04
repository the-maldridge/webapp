package webapp

import (
	"bytes"
	"context"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/the-maldridge/webapp/theme/builtin"
	"github.com/the-maldridge/webapp/tmpl"
)

// The signatures below are the smallest thing each format's first bytes have to
// be for http.DetectContentType to name them, which is what the corroborating
// check in brandContentType compares against. They are not complete files: the
// framework never decodes a graphic, and neither does anything here.
var (
	pngBytes  = []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
	jpegBytes = []byte("\xff\xd8\xff\xe0\x00\x10JFIF")
	gifBytes  = []byte("GIF89a\x01\x00\x01\x00")
	webpBytes = []byte("RIFF\x10\x00\x00\x00WEBPVP8 ")
	avifBytes = []byte("\x00\x00\x00\x20ftypavif")
	svgBytes  = []byte(`<?xml version="1.0" encoding="UTF-8"?>` +
		`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 8 8"><rect width="8" height="8"/></svg>`)
)

// brandTree is a filesystem holding one graphic plus a sibling that must never
// become reachable.
func brandTree(data []byte, name string) fstest.MapFS {
	return fstest.MapFS{
		"brand/" + name:   &fstest.MapFile{Data: data},
		"brand/other.png": &fstest.MapFile{Data: pngBytes},
		"notes.txt":       &fstest.MapFile{Data: []byte("not for the web")},
	}
}

// imageOption is the option nearly every test below wants: a graphic at a known
// name in a tree with a sibling in it.
func imageOption(data []byte, name string, extra ...func(*LoginTitle)) Option {
	title := LoginTitle{Mode: LoginTitleImage, FS: brandTree(data, name), Path: "brand/" + name}
	for _, set := range extra {
		set(&title)
	}
	return WithLoginTitle(title)
}

// loginPageBody renders the framework's login page and returns what came back.
func loginPageBody(t *testing.T, a *App) string {
	t.Helper()

	a.Route("/login", func(r Router) {
		r.Get("/", func(w http.ResponseWriter, r *http.Request) {
			a.View(w, r, "@core/login.p2", Context{})
		})
	})

	rec := a.get(t, "/login")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /login = %d, body: %s", rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

// headingIn returns the page's first h1 element. Assertions about the heading look
// at it rather than at the page, because the base layout's viewport meta tag
// contains "width=" and its footer contains the words "Sign in" for the navigation,
// so a whole-page search finds things the heading never printed.
func headingIn(t *testing.T, body string) string {
	t.Helper()

	start := strings.Index(body, "<h1")
	if start < 0 {
		t.Fatalf("the page has no h1:\n%s", body)
	}
	end := strings.Index(body[start:], "</h1>")
	if end < 0 {
		t.Fatalf("the page's h1 is unclosed:\n%s", body)
	}
	return body[start : start+end+len("</h1>")]
}

func TestLoginTitleDefaultsToTheFrameworkHeading(t *testing.T) {
	a := newTestApp(t)

	body := loginPageBody(t, a)
	heading := headingIn(t, body)
	if heading != `<h1 class="login-heading">Sign in</h1>` {
		t.Errorf("the default heading changed: %s", heading)
	}
	if strings.Contains(heading, "<img") {
		t.Errorf("an application that configured nothing gained a graphic: %s", heading)
	}
}

// The zero value of LoginTitle is what every application that has never heard of
// this feature carries, so passing it explicitly has to be the same as passing
// nothing at all.
func TestLoginTitleZeroValueIsTheHeading(t *testing.T) {
	a := newTestApp(t, WithLoginTitle(LoginTitle{}))

	if !strings.Contains(loginPageBody(t, a), `<h1 class="login-heading">Sign in</h1>`) {
		t.Error("an explicit zero LoginTitle did not render the default heading")
	}
}

func TestLoginTitleTextOverride(t *testing.T) {
	a := newTestApp(t, WithLoginTitle(LoginTitle{Mode: LoginTitleText, Text: "Widget Co Portal"}))

	body := loginPageBody(t, a)
	if !strings.Contains(body, `<h1 class="login-heading">Widget Co Portal</h1>`) {
		t.Errorf("the chosen words did not reach the heading:\n%s", body)
	}
	// The page title is the site title, which this setting does not touch: an
	// operator changing the words above the form should not find every browser
	// tab renamed.
	if !strings.Contains(body, `<title>Sign in · TESTAPP</title>`) {
		t.Errorf("the page title changed with the heading:\n%s", body)
	}
}

// The heading is escaped by the template like any other value, because the words
// come from configuration and configuration is not a place markup can be smuggled
// in from.
func TestLoginTitleTextIsEscaped(t *testing.T) {
	a := newTestApp(t, WithLoginTitle(LoginTitle{Text: `<script>alert(1)</script>`}))

	body := loginPageBody(t, a)
	if strings.Contains(body, "<script>alert(1)") {
		t.Errorf("a heading was written to the page unescaped:\n%s", body)
	}
	if !strings.Contains(body, "&lt;script&gt;") {
		t.Errorf("the heading disappeared rather than being escaped:\n%s", body)
	}
}

func TestLoginTitleNoneHidesTheWordsAndKeepsTheHeading(t *testing.T) {
	a := newTestApp(t, WithSiteTitle("Widget Co"), WithLoginTitle(LoginTitle{Mode: LoginTitleNone}))

	body := loginPageBody(t, a)
	heading := headingIn(t, body)
	if heading != `<h1 class="login-heading visually-hidden">Sign in</h1>` {
		t.Errorf("the hidden heading is not the one the stylesheet clips: %s", heading)
	}
	if strings.Contains(heading, "<img") {
		t.Errorf("a hidden heading came with a graphic: %s", heading)
	}
	// The name survives where it is the only thing identifying the page: the
	// browser tab, which a screen reader announces first.
	if !strings.Contains(body, "Widget Co") {
		t.Errorf("hiding the heading also removed the application's name:\n%s", body)
	}
}

func TestLoginTitleImage(t *testing.T) {
	a := newTestApp(t, WithSiteTitle("Widget Co"), imageOption(pngBytes, "acme.png"))

	body := loginPageBody(t, a)
	heading := headingIn(t, body)
	if !strings.HasPrefix(heading, `<h1 class="login-heading"><img class="login-brand" src="/-/brand/acme.png`) {
		t.Errorf("the graphic is not in the heading: %s", heading)
	}
	if !strings.Contains(heading, `alt="Widget Co"`) {
		t.Errorf("the graphic's alternative text did not fall back to the site title: %s", heading)
	}
	if strings.Contains(heading, "width=") {
		t.Errorf("dimensions the application did not give were invented: %s", heading)
	}
	if strings.Contains(heading, "Sign in") {
		t.Errorf("an image heading still printed the words: %s", heading)
	}
}

func TestLoginTitleImageAltAndDimensions(t *testing.T) {
	a := newTestApp(t, imageOption(pngBytes, "acme.png", func(ti *LoginTitle) {
		ti.Alt = "Acme"
		ti.Width = 120
		ti.Height = 40
	}))

	body := loginPageBody(t, a)
	if !strings.Contains(body, `alt="Acme"`) {
		t.Errorf("the alternative text was not honoured:\n%s", body)
	}
	if !strings.Contains(body, `width="120" height="40"`) {
		t.Errorf("the dimensions were not written so the browser reserves the space:\n%s", body)
	}
}

// A graphic's alternative text is escaped too, and the quote is the character that
// matters: an attribute boundary in a value coming from configuration would let
// that value add attributes to the img.
func TestLoginTitleImageAltCannotEscapeItsAttribute(t *testing.T) {
	a := newTestApp(t, imageOption(pngBytes, "acme.png", func(ti *LoginTitle) {
		ti.Alt = `" onerror="alert(1)`
	}))

	body := loginPageBody(t, a)
	if strings.Contains(body, `onerror="alert(1)`) {
		t.Errorf("an alternative text escaped its attribute:\n%s", body)
	}
}

// Only the one named file is routable. The tree it came from may contain anything,
// and none of it becomes a URL.
func TestLoginBrandRouteServesTheNamedFileOnly(t *testing.T) {
	a := newTestApp(t, imageOption(pngBytes, "acme.png"))

	rec := a.get(t, "/-/brand/acme.png")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET the graphic = %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "image/png" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); !strings.Contains(got, "max-age=") {
		t.Errorf("Cache-Control = %q", got)
	}
	if got := rec.Header().Get("ETag"); got == "" {
		t.Error("no ETag, so a browser revalidates by refetching the whole file")
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, and this response carries a type the client is being told to trust", got)
	}
	if !bytes.Equal(rec.Body.Bytes(), pngBytes) {
		t.Errorf("the body is not the file: %q", rec.Body.Bytes())
	}

	conditional := httptest.NewRequest(http.MethodGet, "/-/brand/acme.png", nil)
	conditional.Header.Set("If-None-Match", rec.Header().Get("ETag"))
	if code := a.send(t, conditional).Code; code != http.StatusNotModified {
		t.Errorf("a conditional request for an unchanged graphic = %d, want 304", code)
	}

	for _, target := range []string{"/-/brand/other.png", "/-/brand/notes.txt", "/-/brand/", "/-/brand"} {
		if code := a.get(t, target).Code; code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404: only the named file is public", target, code)
		}
	}
}

// The URL in the template and the URL the route answers must be the same string,
// which they are because both read it from the same place. A test comparing them is
// the only thing that keeps a change to one half from producing a login page with a
// broken image.
func TestLoginBrandURLMatchesTheRenderedSrc(t *testing.T) {
	a := newTestApp(t, imageOption(pngBytes, "acme.png"))

	src := a.loginTitle().Src
	if !strings.HasPrefix(src, LoginBrandPrefix+"/acme.png") {
		t.Fatalf("Src = %q", src)
	}
	if code := a.get(t, src).Code; code != http.StatusOK {
		t.Errorf("GET %s = %d, and that is the URL the login page was handed", src, code)
	}
}

// Subdirectories are the application's organisation and are not repeated in the URL,
// so a name below a directory is served under its base name.
func TestLoginBrandNameIsTheBaseOfThePath(t *testing.T) {
	a := newTestApp(t, imageOption(pngBytes, "deep/inner/acme.png"))

	if got := a.loginTitle().Src; !strings.HasPrefix(got, LoginBrandPrefix+"/acme.png") {
		t.Errorf("Src = %q, want the base name below the brand prefix", got)
	}
	if code := a.get(t, LoginBrandPrefix+"/acme.png").Code; code != http.StatusOK {
		t.Errorf("GET the graphic = %d", code)
	}
}

// An SVG is a document that can carry script, served from the application's own
// origin. Inside an img element it is inert; opened directly it is not, and the
// framework ships no Content-Security-Policy, so the response hardens itself.
func TestLoginBrandServesSVGWithHardeningHeaders(t *testing.T) {
	a := newTestApp(t, imageOption(svgBytes, "acme.svg"))

	rec := a.get(t, "/-/brand/acme.svg")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET the graphic = %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "image/svg+xml" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := rec.Header().Get("Content-Disposition"); got != "attachment" {
		t.Errorf("Content-Disposition = %q, and a direct navigation would render it", got)
	}
	if got := rec.Header().Get("Content-Security-Policy"); got != "default-src 'none'" {
		t.Errorf("Content-Security-Policy = %q", got)
	}
}

func TestLoginBrandRasterTypes(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
		want string
	}{
		{"acme.png", pngBytes, "image/png"},
		{"acme.jpg", jpegBytes, "image/jpeg"},
		{"acme.jpeg", jpegBytes, "image/jpeg"},
		{"acme.gif", gifBytes, "image/gif"},
		{"acme.webp", webpBytes, "image/webp"},
		{"acme.avif", avifBytes, "image/avif"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newTestApp(t, imageOption(tc.data, tc.name))

			rec := a.get(t, "/-/brand/"+tc.name)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET the graphic = %d, body: %s", rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Content-Type"); got != tc.want {
				t.Errorf("Content-Type = %q, want %q", got, tc.want)
			}
		})
	}
}

// A filesystem whose files cannot seek is still a filesystem somebody will pass, and
// the login page still needs its picture.
func TestLoginBrandServesAnUnseekableFile(t *testing.T) {
	a := newTestApp(t, WithLoginTitle(LoginTitle{
		Mode: LoginTitleImage,
		FS:   unseekableFS{brandTree(pngBytes, "acme.png")},
		Path: "brand/acme.png",
		Alt:  "Acme",
	}))

	rec := a.get(t, "/-/brand/acme.png")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET the graphic = %d", rec.Code)
	}
	if !bytes.Equal(rec.Body.Bytes(), pngBytes) {
		t.Errorf("the body is not the file: %q", rec.Body.Bytes())
	}

	conditional := httptest.NewRequest(http.MethodGet, "/-/brand/acme.png", nil)
	conditional.Header.Set("If-None-Match", rec.Header().Get("ETag"))
	if code := a.send(t, conditional).Code; code != http.StatusNotModified {
		t.Errorf("a conditional request = %d, want 304 even without a seeker", code)
	}
}

func TestLoginBrandServedWithTemplatingDisabled(t *testing.T) {
	a := newTestApp(t, WithNoTemplates(), imageOption(pngBytes, "acme.png"))

	if code := a.get(t, "/-/brand/acme.png").Code; code != http.StatusOK {
		t.Errorf("GET the graphic = %d, and an API-only deployment still has the URL", code)
	}
}

func TestLoginTitleRefusals(t *testing.T) {
	okFS := brandTree(pngBytes, "acme.png")

	for _, tc := range []struct {
		name    string
		title   LoginTitle
		wantsIn string
	}{
		{
			name:    "image without a filesystem",
			title:   LoginTitle{Mode: LoginTitleImage, Path: "acme.png"},
			wantsIn: "fs.FS",
		},
		{
			name:    "image without a name",
			title:   LoginTitle{Mode: LoginTitleImage, FS: okFS},
			wantsIn: "Path",
		},
		{
			name:    "image with an absolute path",
			title:   LoginTitle{Mode: LoginTitleImage, FS: okFS, Path: "/etc/passwd"},
			wantsIn: "absolute",
		},
		{
			name:    "image climbing out",
			title:   LoginTitle{Mode: LoginTitleImage, FS: okFS, Path: "../secret.png"},
			wantsIn: "climbs out",
		},
		{
			name:    "image with a name needing quoting",
			title:   LoginTitle{Mode: LoginTitleImage, FS: okFS, Path: "a name.png"},
			wantsIn: "letters, digits",
		},
		{
			name:    "image with no extension",
			title:   LoginTitle{Mode: LoginTitleImage, FS: okFS, Path: "acme"},
			wantsIn: "not a supported login graphic",
		},
		{
			name:    "unknown mode",
			title:   LoginTitle{Mode: "picture"},
			wantsIn: "unknown mode",
		},
		{
			name:    "filesystem under text",
			title:   LoginTitle{Mode: LoginTitleText, FS: okFS},
			wantsIn: "text",
		},
		{
			name:    "path under none",
			title:   LoginTitle{Mode: LoginTitleNone, Path: "acme.png"},
			wantsIn: "none",
		},
		{
			name:    "words under none",
			title:   LoginTitle{Mode: LoginTitleNone, Text: "Acme"},
			wantsIn: "nowhere to go",
		},
		{
			name:    "alternative text under text",
			title:   LoginTitle{Mode: LoginTitleText, Alt: "Acme"},
			wantsIn: "describes nothing",
		},
		{
			name:    "dimensions under none",
			title:   LoginTitle{Mode: LoginTitleNone, Width: 10, Height: 10},
			wantsIn: "size nothing",
		},
		{
			name:    "width without height",
			title:   LoginTitle{Mode: LoginTitleImage, FS: okFS, Path: "brand/acme.png", Width: 100},
			wantsIn: "aspect ratio",
		},
		{
			name:    "negative height",
			title:   LoginTitle{Mode: LoginTitleImage, FS: okFS, Path: "brand/acme.png", Height: -1},
			wantsIn: "negative",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := newTestAppNoBuild(t, WithLoginTitle(tc.title))
			if err == nil {
				t.Fatal("an unusable login title was accepted")
			}
			if !strings.Contains(err.Error(), tc.wantsIn) {
				t.Errorf("the error does not name the problem (%q): %v", tc.wantsIn, err)
			}
		})
	}
}

// A configured file that is not there is a startup failure, and the message lists
// what the directory does hold, because the usual cause is a renamed file or an
// embed directive that stopped matching.
func TestLoginTitleMissingFileNamesWhatIsThere(t *testing.T) {
	_, err := newTestAppNoBuild(t, WithLoginTitle(LoginTitle{
		Mode: LoginTitleImage,
		FS:   fstest.MapFS{"brand/acme.png": &fstest.MapFile{Data: pngBytes}},
		Path: "brand/missing.png",
	}))
	if err == nil {
		t.Fatal("a graphic that does not exist was accepted")
	}
	for _, want := range []string{"brand/missing.png", "acme.png"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error neither names the missing file nor lists what is present (%q): %v", want, err)
		}
	}
}

func TestLoginTitleUnsupportedExtension(t *testing.T) {
	_, err := newTestAppNoBuild(t, imageOption([]byte("II*\x00"), "acme.tiff"))
	if err == nil {
		t.Fatal("a TIFF was accepted as a login graphic")
	}
	for _, want := range []string{".svg", ".png", ".avif"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not list the supported extensions: %v", err)
		}
	}
}

// A file whose bytes are one image type and whose extension says another is either
// a mislabelled file or somebody testing what this endpoint will claim to be.
func TestLoginTitleRefusesAFileThatIsNotWhatItSays(t *testing.T) {
	_, err := newTestAppNoBuild(t, imageOption(pngBytes, "acme.gif"))
	if err == nil {
		t.Fatal("a PNG named acme.gif was accepted")
	}
	if !strings.Contains(err.Error(), "disagree") {
		t.Errorf("the error does not describe the contradiction: %v", err)
	}

	_, err = newTestAppNoBuild(t, imageOption([]byte("<html><body>not an image</body></html>"), "acme.png"))
	if err == nil {
		t.Fatal("an HTML document named acme.png was accepted")
	}
	if !strings.Contains(err.Error(), "disagree") {
		t.Errorf("the error does not describe the contradiction: %v", err)
	}
}

func TestLoginTitleRefusesAnOversizeGraphic(t *testing.T) {
	_, err := newTestAppNoBuild(t, imageOption(append(append([]byte{}, pngBytes...), bytes.Repeat([]byte{0}, maxBrandBytes)...), "acme.png"))
	if err == nil {
		t.Fatal("a graphic over the limit was accepted")
	}
	if !strings.Contains(err.Error(), "byte limit") {
		t.Errorf("the error does not say why it refused: %v", err)
	}
}

func TestLoginTitleFromEnvironment(t *testing.T) {
	t.Run("hides the heading", func(t *testing.T) {
		t.Setenv("TESTAPP_LOGIN_TITLE", "none")

		a := newTestApp(t)
		if got := a.loginTitle().Kind; got != string(LoginTitleNone) {
			t.Errorf("Kind = %q", got)
		}
		if !strings.Contains(loginPageBody(t, a), "visually-hidden") {
			t.Error("the environment said nothing above the form and the page printed words anyway")
		}
	})

	t.Run("chooses words", func(t *testing.T) {
		t.Setenv("TESTAPP_LOGIN_TITLE", "text Widget Co Portal")

		body := loginPageBody(t, newTestApp(t))
		if !strings.Contains(body, `<h1 class="login-heading">Widget Co Portal</h1>`) {
			t.Errorf("the words the operator chose did not reach the page:\n%s", body)
		}
	})

	// A value that is neither a keyword nor a filename is refused rather than
	// guessed at: the two possible guesses are a heading that reads like a
	// filename and a missing file, and both are quieter than a startup error.
	t.Run("refuses an unrecognised value", func(t *testing.T) {
		t.Setenv("TESTAPP_LOGIN_TITLE", "Widget Co Portal")

		_, err := newTestAppNoBuild(t)
		if err == nil {
			t.Fatal("an unrecognised login title value was accepted")
		}
		if !strings.Contains(err.Error(), "TESTAPP_LOGIN_TITLE") {
			t.Errorf("the error does not name the variable: %v", err)
		}
	})

	// The environment can select a file the binary contains, using the filesystem
	// the developer supplied, and cannot reach one it does not.
	t.Run("selects another file from the supplied filesystem", func(t *testing.T) {
		t.Setenv("TESTAPP_LOGIN_TITLE", "brand/other.png")

		a := newTestApp(t, imageOption(pngBytes, "acme.png"))
		if !strings.Contains(loginPageBody(t, a), `src="/-/brand/other.png`) {
			t.Error("the environment chose a different graphic and the page did not listen")
		}
		if code := a.get(t, "/-/brand/other.png").Code; code != http.StatusOK {
			t.Errorf("GET the selected graphic = %d", code)
		}
	})

	t.Run("refuses to name a file with no filesystem", func(t *testing.T) {
		t.Setenv("TESTAPP_LOGIN_TITLE", "brand/other.png")

		_, err := newTestAppNoBuild(t)
		if err == nil {
			t.Fatal("the environment named a graphic nobody supplied a filesystem for")
		}
		if !strings.Contains(err.Error(), "TESTAPP_LOGIN_TITLE") || !strings.Contains(err.Error(), "filesystem") {
			t.Errorf("the error does not explain that a filesystem is missing: %v", err)
		}
	})

	// Overriding an option is the point: the developer's choice is compiled in and
	// an operator cannot edit a binary.
	t.Run("overrides what the application configured", func(t *testing.T) {
		t.Setenv("TESTAPP_LOGIN_TITLE", "off")

		a := newTestApp(t, imageOption(pngBytes, "acme.png"))
		body := loginPageBody(t, a)
		if strings.Contains(body, "<img") {
			t.Errorf("the operator turned the heading off and a graphic still rendered:\n%s", body)
		}
		if !strings.Contains(body, "visually-hidden") {
			t.Error("an overridden image title left no hidden heading behind")
		}
	})

	// Turning an image off leaves no stale path or alternative text behind, which is
	// what keeps the configuration the rest of the framework reads always valid.
	t.Run("leaves no image settings behind", func(t *testing.T) {
		t.Setenv("TESTAPP_LOGIN_TITLE", "hidden")

		a := newTestApp(t, imageOption(pngBytes, "acme.png", func(ti *LoginTitle) { ti.Alt = "Acme" }))
		if err := a.Config.Validate(); err != nil {
			t.Errorf("the merged configuration is not valid: %v", err)
		}
		if got := a.loginTitle(); got.Alt != "" || got.Src != "" {
			t.Errorf("image fields survived the override: %+v", got)
		}
	})
}

// A theme that draws its own heading is making a decision, so construction succeeds;
// a theme that has never heard of the variable is a silent no-op, so it says so once.
//
// The message is spelled out in full because the test recorder compares messages
// exactly, which is the behaviour a test wants and the reason the constant exists.
const ignoredLoginTitle = "webapp: the active theme's login page never reads loginTitle, " +
	"so WithLoginTitle has no visible effect until the theme does"

func TestLoginTitleWarnsWhenTheThemeIgnoresIt(t *testing.T) {
	withCleanThemeRegistry(t)

	RegisterTheme(testTheme("noheading", minimalThemeFiles()))
	logs := &recorder{}

	newTestApp(t, WithTheme("noheading"), WithLogger(slogWith(logs)), imageOption(pngBytes, "acme.png"))

	if got := logs.atLevels(ignoredLoginTitle); len(got) != 1 {
		t.Fatalf("a theme that ignores loginTitle produced %d warnings, want exactly one", len(got))
	}

	// Text mode is what every application already has, and the builtin theme's
	// login page renders it without reading the variable's image half, so the
	// warning is not for that.
	logs = &recorder{}
	newTestApp(t, WithTheme("noheading"), WithLogger(slogWith(logs)))
	if _, ok := logs.find(ignoredLoginTitle); ok {
		t.Error("the default configuration was warned about")
	}
}

func TestLoginTitleNoWarningForTheBuiltinTheme(t *testing.T) {
	logs := &recorder{}

	newTestApp(t, WithLogger(slogWith(logs)), imageOption(pngBytes, "acme.png"))

	if _, ok := logs.find(ignoredLoginTitle); ok {
		t.Error("the framework's own theme was warned about for reading the variable it does read")
	}
}

// A theme tested with themetest, and any other renderer built without the
// framework's globals, renders this template with loginTitle undefined. pongo2
// resolves an undefined path to nothing rather than failing, and the else branch
// then prints the heading the page has always printed.
func TestLoginPageRendersWithoutTheFrameworkGlobals(t *testing.T) {
	reg := tmpl.New()
	if err := reg.Mount("core", builtin.FS()); err != nil {
		t.Fatalf("Mount: %v", err)
	}
	render, err := tmpl.NewRenderer(reg)
	if err != nil {
		t.Fatalf("NewRenderer: %v", err)
	}

	var out bytes.Buffer
	if err := render.Render(context.Background(), &out, "@core/login.p2", map[string]any{}); err != nil {
		t.Fatalf("Render: %v", err)
	}
	if !strings.Contains(out.String(), `<h1 class="login-heading">Sign in</h1>`) {
		t.Errorf("a login page rendered without loginTitle lost its heading:\n%s", out.String())
	}
}

// unseekableFS opens files that cannot seek, which is what a filesystem with no
// notion of ranges hands a handler.
type unseekableFS struct{ fs.FS }

func (f unseekableFS) Open(name string) (fs.File, error) {
	file, err := f.FS.Open(name)
	if err != nil {
		return nil, err
	}
	return plainFile{file}, nil
}

// plainFile is a file with the methods fs.File promises and nothing more. Embedding
// the interface is the whole trick: no promoted Seek, so the handler's type
// assertion misses and the copy path is taken.
type plainFile struct{ fs.File }
