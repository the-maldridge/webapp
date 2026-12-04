package webapp

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"path"
	"sort"
	"strings"
)

// The login page's heading.
//
// Every application has a name, and the framework's login page has always said
// "Sign in" instead of it, which reads as though the operator of a deployment
// cannot be identified from its own sign-in screen. That is not only cosmetic:
// a user with four bookmarks lands on a page that tells them nothing about which
// system is asking for their password, and a page that asks for a credential
// without identifying itself is the shape of a phishing page.
//
// The three states here are named rather than inferred from which fields happen
// to be empty. Inferring would mean an application that set only an image and
// nothing else silently becoming a text heading the moment someone cleared the
// image path, and the whole point of the feature is that the heading on the
// login page is never an accident.

// LoginBrandPrefix is the URL prefix a login graphic is served from.
//
// The framework reserves "/-" for its own endpoints (HeartbeatPath is the other
// name below it) and leaves "/static" to modules, whose namespaces are chosen by
// whoever wrote the module. A graphic cannot live below "/static": a module is
// free to claim the namespace "brand", and would then either collide with the
// logo or quietly take over the URL the login page asks for.
const LoginBrandPrefix = "/-/brand"

// defaultLoginHeading is the heading a login page shows when the application has
// expressed no opinion. It is also what the builtin theme prints for a heading
// that is visually hidden, because a document needs an h1 either way.
const defaultLoginHeading = "Sign in"

// maxBrandBytes bounds the login graphic. The bound exists so that a deployment
// which points the setting at something that is not a logo, a scanned PDF or a
// video, cannot make the login page depend on a megabyte-scale object the server
// re-reads for every unauthenticated visitor.
const maxBrandBytes = 1 << 20

// LoginTitleMode selects what the login page shows in place of the words
// "Sign in".
type LoginTitleMode string

const (
	// LoginTitleText shows a word, either the default or one the application
	// chose. It is the zero value, so an application that never mentions
	// login titles keeps the heading it has always had.
	LoginTitleText LoginTitleMode = "text"

	// LoginTitleImage shows a graphic supplied as a name inside an fs.FS. The
	// framework serves that one file itself and refuses to start if the name is
	// not in the filesystem, because a login page whose logo 404s is a defect
	// nobody finds until somebody looks at the screenshot.
	LoginTitleImage LoginTitleMode = "image"

	// LoginTitleNone hides the heading. The name survives for the page title and
	// for assistive technology; what disappears is the words printed above the
	// form, which is what a deployment with the name already in the site header
	// wants.
	LoginTitleNone LoginTitleMode = "none"
)

// LoginTitle describes the login page's heading.
//
// The framework supplies data and the theme draws it: which of these fields
// become markup, and what class names they carry, belongs to the theme, so a
// theme that has not heard of login titles renders the word it always rendered
// rather than something wrong.
type LoginTitle struct {
	// Mode selects which of the three headings is drawn.
	Mode LoginTitleMode

	// Text is the word shown in Mode text. Empty means the default heading.
	Text string

	// FS is the filesystem holding the graphic in Mode image. It is read at
	// startup to validate the file and once per request to serve it, so it has
	// to be safe for concurrent use, which every embedded filesystem is.
	FS fs.FS

	// Path names the file inside FS. Only this one file is ever served, so the
	// filesystem may hold anything else it likes without any of it becoming
	// reachable over HTTP.
	Path string

	// Alt is the graphic's alternative text. Empty means the site title, because
	// an image that is the application's name has exactly one useful description
	// and an empty one makes the login page's heading nameless.
	Alt string

	// Width and Height are the intrinsic pixel dimensions, written into the img
	// element so the browser reserves the space before the graphic arrives. They
	// are set together or not at all: one alone is a guess at an aspect ratio.
	Width  int
	Height int
}

// WithLoginTitle decides what the login page shows instead of "Sign in".
//
// The text form is the one most applications want and needs nothing but a word.
// The image form needs a filesystem, which cannot come from the environment, so
// an operator who wants a different picture can select among the files the
// application already shipped and can switch the heading off entirely, but
// cannot introduce a file the binary does not contain.
func WithLoginTitle(title LoginTitle) Option {
	return func(c *Config) error {
		normalized, err := normalizeLoginTitle(title)
		if err != nil {
			return fmt.Errorf("WithLoginTitle: %w", err)
		}
		c.LoginTitle = normalized
		return nil
	}
}

// mode reads the configured mode with its zero value taken as words, which is what
// makes a configuration nobody touched behave like one explicitly set to the
// heading the framework has always printed. WithLoginTitle normalizes on the way
// in; a Config assembled by hand has no such guarantee, so the readers ask here.
func (t LoginTitle) mode() LoginTitleMode {
	if t.Mode == "" {
		return LoginTitleText
	}
	return t.Mode
}

// validate reports a description's problems without normalizing it, which is what
// a Config assembled by hand needs: its own Validate reports everything wrong at
// once, and rewriting fields while doing so would mean the caller's struct
// changes under them.
func (t LoginTitle) validate() error {
	_, err := normalizeLoginTitle(t)
	return err
}

// loginTitleFromEnv interprets the environment's value for the login heading.
//
// The value overrides whatever an option configured, which is the opposite of
// how the address and the theme behave, and is right for a different reason:
// those are choices about where a process runs, and this is a choice about what
// a page says. An operator who has to rebuild a binary to take a customer's logo
// off a login page will get there by editing the template instead, which is the
// outcome this setting exists to prevent.
//
// The word form is prefixed with "text" rather than guessed from the value,
// because the two possible readings of "logo.pmg" are a heading that reads
// "logo.pmg" and a missing file, and the first one is a defect nobody notices.
// An unrecognised value therefore stops the process and lists what it accepted.
func (c *Config) loginTitleFromEnv(v string) (LoginTitle, error) {
	v = strings.TrimSpace(v)
	lower := strings.ToLower(v)

	switch {
	case lower == "none" || lower == "off" || lower == "hidden":
		// Rebuilt from scratch rather than cleared field by field, so a graphic
		// the application configured cannot survive an operator turning the
		// heading off.
		return LoginTitle{Mode: LoginTitleNone}, nil
	case lower == "text":
		return LoginTitle{Mode: LoginTitleText}, nil
	case strings.HasPrefix(lower, "text "):
		return LoginTitle{Mode: LoginTitleText, Text: strings.TrimSpace(v[len("text"):])}, nil
	default:
		// The filesystem and the alternative text stay, because they describe the
		// slot rather than the file, and the operator changed only the file.
		if c.LoginTitle.FS == nil {
			return LoginTitle{}, fmt.Errorf("%q names a graphic, and no filesystem was supplied for it: "+
				"WithLoginTitle has to give the framework an fs.FS to read %s from", v, v)
		}
		merged := c.LoginTitle
		merged.Mode = LoginTitleImage
		merged.Path = v
		return normalizeLoginTitle(merged)
	}
}

// normalizeLoginTitle validates a description and fills the zero mode, so that
// the configuration the rest of the framework reads is always one of the three
// states rather than a near miss.
func normalizeLoginTitle(t LoginTitle) (LoginTitle, error) {
	var errs []error

	switch t.Mode {
	case "", LoginTitleText:
		t.Mode = LoginTitleText
		errs = append(errs, rejectImageFields(t)...)
	case LoginTitleNone:
		if strings.TrimSpace(t.Text) != "" {
			errs = append(errs, fmt.Errorf("mode %q shows no words, so Text %q has nowhere to go", t.Mode, t.Text))
		}
		errs = append(errs, rejectImageFields(t)...)
	case LoginTitleImage:
		if t.FS == nil {
			errs = append(errs, errors.New("mode image needs an fs.FS to read the graphic from; "+
				"a name alone cannot be opened"))
		}
		if err := brandPathError(t.Path); err != nil {
			errs = append(errs, err)
		} else if _, err := brandSupportedType(brandURLName(t.Path)); err != nil {
			// The extension is checked here rather than left to the moment the
			// file is read, because "which extensions work" is a question about
			// the setting, not about the filesystem, and an application that
			// passes a TIFF should hear about it where it made the call.
			errs = append(errs, err)
		}
		if t.Width < 0 || t.Height < 0 {
			errs = append(errs, fmt.Errorf("dimensions may not be negative, got %dx%d", t.Width, t.Height))
		}
		if (t.Width == 0) != (t.Height == 0) {
			errs = append(errs, fmt.Errorf("dimensions are given as a pair, got %dx%d; one alone is a guess at "+
				"an aspect ratio", t.Width, t.Height))
		}
	default:
		errs = append(errs, fmt.Errorf("unknown mode %q, want one of %q, %q, %q",
			t.Mode, LoginTitleText, LoginTitleImage, LoginTitleNone))
	}

	return t, errors.Join(errs...)
}

// rejectImageFields reports the fields that only the image mode can use.
//
// They are refused rather than ignored. A Text set under image mode, or an
// Alt set under text mode, is somebody's intention that is about to be dropped,
// and the cheapest way to lose it is for the field to be silently unused until
// someone wonders why the alternative text they wrote never appeared.
func rejectImageFields(t LoginTitle) []error {
	var errs []error
	if t.FS != nil {
		errs = append(errs, fmt.Errorf("mode %q draws no graphic, so a filesystem has nothing to be read from", t.Mode))
	}
	if strings.TrimSpace(t.Path) != "" {
		errs = append(errs, fmt.Errorf("mode %q draws no graphic, so Path %q names nothing", t.Mode, t.Path))
	}
	if strings.TrimSpace(t.Alt) != "" {
		errs = append(errs, fmt.Errorf("mode %q draws no graphic, so Alt %q describes nothing", t.Mode, t.Alt))
	}
	if t.Width != 0 || t.Height != 0 {
		errs = append(errs, fmt.Errorf("mode %q draws no graphic, so the dimensions %dx%d size nothing",
			t.Mode, t.Width, t.Height))
	}
	return errs
}

// brandPathError reports a Path that cannot become a served name.
//
// The check is not about the filesystem's own sandboxing, which fs.FS provides:
// it is about the URL. The served name is the last element of the path, so a
// path containing traversal or a separator would put something below the prefix
// that is not the file anyone intended, and a base name with a space or a
// question mark in it produces a URL that no browser quotes the same way twice.
func brandPathError(p string) error {
	name := strings.TrimSpace(p)
	if name == "" {
		return errors.New("mode image needs a Path naming the graphic inside the filesystem")
	}
	cleaned := path.Clean(name)
	switch {
	case path.IsAbs(cleaned):
		return fmt.Errorf("Path %q is absolute; it has to be a name inside the filesystem that was given", p)
	case cleaned == ".." || strings.HasPrefix(cleaned, "../"):
		return fmt.Errorf("Path %q climbs out of the filesystem that was given", p)
	}
	base := path.Base(cleaned)
	if !validBrandName(base) {
		return fmt.Errorf("Path %q would be served as %q, which has to consist of letters, digits, dots, "+
			"hyphens and underscores", p, base)
	}
	return nil
}

// validBrandName reports whether a base name is safe to put in a URL path
// segment without quoting it.
func validBrandName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

// brandURLName is the name a graphic is served under: the last element of the
// path the application gave.
//
// Only the base name appears in the URL because the directories in front of it
// are the application's own organisation and a URL that repeats them leaks a
// layout nobody asked about, and because the served route has to be one exact
// path rather than a subtree.
func brandURLName(p string) string {
	return path.Base(path.Clean(strings.TrimSpace(p)))
}

// brandImageTypes maps an extension to the Content-Type the framework sends.
//
// The table is local rather than mime.TypeByExtension because what is being
// decided is how a browser may interpret a byte stream that arrives from this
// application's own origin. The standard library's table is seeded from the
// host's mime.types file, so an answer that can be edited by the machine the
// binary runs on has no business making that decision.
var brandImageTypes = map[string]string{
	".png":  "image/png",
	".jpg":  "image/jpeg",
	".jpeg": "image/jpeg",
	".gif":  "image/gif",
	".webp": "image/webp",
	".avif": "image/avif",
	".svg":  "image/svg+xml",
}

// brandSupportedType returns the type a file extension promises, refusing an
// extension the framework has no type for.
func brandSupportedType(name string) (string, error) {
	declared, ok := brandImageTypes[strings.ToLower(path.Ext(name))]
	if !ok {
		return "", fmt.Errorf("%q is not a supported login graphic; supported extensions are %s",
			name, strings.Join(brandExtensions(), ", "))
	}
	return declared, nil
}

// brandContentType resolves the type to serve for a graphic, and refuses a file
// whose bytes are something else wearing the extension.
func brandContentType(name string, head []byte) (string, error) {
	declared, err := brandSupportedType(name)
	if err != nil {
		return "", err
	}

	// The sniffer's opinion is corroborating only, and it has none worth having
	// for vector art: http.DetectContentType calls an SVG text/plain, and calls
	// SVG markup that omits its XML declaration text/html, which is exactly what
	// an HTML document looks like. That is the reason the extension is
	// authoritative here, and the reason a served SVG is offered as a download
	// under a policy that allows it no script.
	sniffed := strings.SplitN(http.DetectContentType(head), ";", 2)[0]
	switch {
	case sniffed == declared:
	case declared == "image/svg+xml":
	case strings.HasPrefix(sniffed, "image/"), sniffed == "text/html":
		return "", fmt.Errorf("%q claims to be %s but its first bytes are %s; a graphic whose contents and "+
			"extension disagree is either a mislabelled file or an attempt to be one", name, declared, sniffed)
	}
	return declared, nil
}

// brandExtensions lists what brandContentType accepts, for error messages.
func brandExtensions() []string {
	exts := make([]string, 0, len(brandImageTypes))
	for ext := range brandImageTypes {
		exts = append(exts, ext)
	}
	sort.Strings(exts)
	return exts
}

// loginTitleValue is what the login template is handed.
//
// Every field is a plain string or int. Kind in particular cannot be the
// LoginTitleMode it came from: pongo2 compares values with == on the underlying
// interface, so a named string type is never equal to a string literal in a
// template, and {% if loginTitle.Kind == "image" %} would quietly take its else
// branch forever.
type loginTitleValue struct {
	Kind   string
	Text   string
	Src    string
	Alt    string
	Width  int
	Height int
}

// loginTitle resolves the configuration into the template's value.
func (a *App) loginTitle() loginTitleValue {
	t := a.Config.LoginTitle

	v := loginTitleValue{
		Kind:   string(LoginTitleText),
		Text:   defaultLoginHeading,
		Width:  t.Width,
		Height: t.Height,
	}
	if strings.TrimSpace(t.Text) != "" {
		v.Text = t.Text
	}

	switch t.Mode {
	case LoginTitleImage:
		v.Kind = string(LoginTitleImage)
		v.Text = ""
		v.Src = stamp(LoginBrandPrefix+"/"+brandURLName(t.Path), a.buildVersion)
		v.Alt = t.Alt
		if strings.TrimSpace(v.Alt) == "" {
			v.Alt = a.siteTitle()
		}
	case LoginTitleNone:
		v.Kind = string(LoginTitleNone)
		v.Text = ""
	}
	return v
}

// installLoginTitle serves the configured graphic.
//
// Everything that can be wrong with the file is discovered here rather than on
// the request: the name, the type, and the size are all knowable from the
// filesystem that was compiled in, and a login page that renders a broken image
// because somebody renamed a file is a defect that survives review, survives
// deployment, and is visible on the one screen every user sees first.
//
// Only the one named file gets a route. Mounting the filesystem would make
// everything else in it public, which is how a logo bundled next to a
// configuration file ends up downloadable by anyone.
func (a *App) installLoginTitle() error {
	t := a.Config.LoginTitle
	if t.Mode != LoginTitleImage {
		return nil
	}

	info, err := fs.Stat(t.FS, t.Path)
	if err != nil {
		return fmt.Errorf("webapp: WithLoginTitle: %q is not in the filesystem that was given (%s), so the "+
			"login page would show a broken image: %w", t.Path, brandDirContents(t.FS, t.Path), err)
	}
	if info.Size() > maxBrandBytes {
		return fmt.Errorf("webapp: WithLoginTitle: %q is %d bytes, over the %d byte limit for a login graphic; "+
			"a picture this large belongs on a page the user asks for, not on the screen every visitor loads "+
			"before they are authenticated", t.Path, info.Size(), maxBrandBytes)
	}

	// The head is read once for the type check and the fingerprint, and then
	// dropped. Keeping the bytes would be the obvious optimisation and the wrong
	// trade: the file is small by the limit above, embedded files are already in
	// the binary's page cache, and holding a copy means the size bound is paid
	// for twice for as long as the process lives.
	f, err := t.FS.Open(t.Path)
	if err != nil {
		return fmt.Errorf("webapp: WithLoginTitle: %q could not be read: %w", t.Path, err)
	}
	defer f.Close()

	const sniffLen = 512
	head := make([]byte, sniffLen)
	n, err := io.ReadFull(f, head)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("webapp: WithLoginTitle: %q could not be read: %w", t.Path, err)
	}

	contentType, err := brandContentType(path.Base(t.Path), head[:n])
	if err != nil {
		return fmt.Errorf("webapp: WithLoginTitle: %w", err)
	}

	hasher := sha256.New()
	hasher.Write(head[:n])
	read, err := io.Copy(hasher, io.LimitReader(f, maxBrandBytes))
	if err != nil {
		return fmt.Errorf("webapp: WithLoginTitle: %q could not be fingerprinted: %w", t.Path, err)
	}
	if int64(n)+read > maxBrandBytes {
		return fmt.Errorf("webapp: WithLoginTitle: %q is larger than the %d byte limit for a login graphic",
			t.Path, maxBrandBytes)
	}
	etag := `"` + base64.RawURLEncoding.EncodeToString(hasher.Sum(nil)[:12]) + `"`

	name := brandURLName(t.Path)
	url := LoginBrandPrefix + "/" + name
	isSVG := contentType == "image/svg+xml"

	a.router().Method(http.MethodGet, url, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := t.FS.Open(t.Path)
		if err != nil {
			// The file was there at startup and is not now, which for an
			// embedded filesystem means the process is broken in a way this
			// handler cannot repair and nobody should have to guess about.
			a.Fail(w, r, http.StatusInternalServerError, fmt.Errorf("login graphic %q: %w", t.Path, err))
			return
		}
		defer body.Close()

		h := w.Header()
		h.Set("Content-Type", contentType)
		h.Set("ETag", etag)
		h.Set("Cache-Control", "public, max-age=3600")
		h.Set("Vary", "Accept-Encoding")
		if isSVG {
			// An SVG is a document that can carry script, and it is being served
			// from the application's own origin. Inside an img element it cannot
			// run any of it, but nothing stops a person opening the URL directly,
			// and the framework ships no Content-Security-Policy for the case.
			// The two headers below close it: the policy allows the document no
			// script and no fetches, and the disposition makes a direct
			// navigation download rather than render. Browsers ignore
			// Content-Disposition on embedded resources, so the login page's
			// img is unaffected.
			h.Set("Content-Disposition", "attachment")
			h.Set("Content-Security-Policy", "default-src 'none'")
		}

		// ServeContent is told the modification time the filesystem gave, which
		// for an embedded file is the zero time, meaning no Last-Modified header.
		// The ETag set above is the validator that matters: ServeContent
		// evaluates If-None-Match against it and answers 304 without the body.
		//
		// It needs a seeker, which fs.File does not promise. Every filesystem
		// anyone is likely to hand this setting, embedded or a directory, gives
		// one, and one that does not still has to be served rather than leave a
		// broken image on the login page: it loses range requests and keeps the
		// validators.
		if seeker, ok := body.(io.ReadSeeker); ok {
			http.ServeContent(w, r, name, info.ModTime(), seeker)
			return
		}
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		if _, err := io.Copy(w, body); err != nil {
			// The headers are already out, so the only report left to make is in
			// the log: the truncated transfer is visible as a broken image, and
			// the reason it broke is not.
			a.log().WarnContext(r.Context(), "webapp: login graphic transfer failed",
				"url", url, "error", err)
		}
	}))

	a.log().Debug("webapp: login graphic installed",
		"url", url,
		"type", contentType,
		"bytes", info.Size())
	return nil
}

// brandDirContents names what is in the same directory as a path that was not
// found, because "not found" without a list is not a hint anyone can act on and
// the usual cause is a file that was renamed, or an embed directive that did not
// include the extension it now uses.
func brandDirContents(tree fs.FS, p string) string {
	dir := path.Dir(strings.TrimSpace(p))
	entries, err := fs.ReadDir(tree, dir)
	if err != nil {
		return "the directory could not be read"
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name()+"/")
			continue
		}
		names = append(names, e.Name())
	}
	if len(names) == 0 {
		return dir + " is empty"
	}
	return dir + " contains: " + strings.Join(names, ", ")
}

// loginTemplate is the framework template whose heading login titles replace. It
// is named here rather than in templates.go because both the setting and the
// startup warning about it need it.
const loginTemplate = "login.p2"

// warnLoginTitleIgnored reports a theme that does not read the login title.
//
// A theme owns its markup, so a theme that draws its own heading is making a
// decision and is not broken; refusing to start would be the framework arguing
// with an application about its own page. Accepting it silently is the other
// failure this repository names over and over: someone configures a logo, every
// page answers 200, and the login page looks untouched with nothing said about
// why. One warning at startup is the whole answer, which is why it happens here
// rather than per render.
func (a *App) warnLoginTitleIgnored() {
	if a.Config.LoginTitle.mode() == LoginTitleText || a.theme.FS() == nil {
		return
	}

	// The theme's own file, not whatever a bare "login.p2" would resolve to: the
	// framework renders its login page by absolute name, an absolute name resolves
	// inside the theme and nowhere else, and an application's file of the same name
	// is its own page, whose markup is nobody's business but its own.
	src, err := fs.ReadFile(a.theme.FS(), loginTemplate)
	if err != nil {
		// No login page to check, which the required-template check has already
		// refused more precisely than this could.
		return
	}
	if !bytes.Contains(src, []byte("loginTitle")) {
		a.log().Warn("webapp: the active theme's login page never reads loginTitle, so WithLoginTitle "+
			"has no visible effect until the theme does",
			"theme", a.theme.Name,
			"mode", string(a.Config.LoginTitle.mode()))
	}
}
