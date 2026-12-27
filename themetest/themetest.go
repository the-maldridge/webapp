// Package themetest checks the contract every theme has to satisfy.
//
// It is exported and depends only on tmpl and the standard library, so a theme
// written in its own module can run it. That is the reason it is a package rather
// than a helper buried in the core's tests: the checks have to run against a theme
// three ways, over every registered theme from the core, against the default theme
// from its own package, and against a third party theme from inside that theme's
// package where no application is constructed at all. A theme that ran only one of
// the three would pass while another found the problem, and the reproduction would
// depend on which package the engineer happened to test.
//
// The checks exist because a theme replaces the templates the framework renders
// when something has already gone wrong. A theme missing an error page is not a
// visual defect, it is a framework that cannot explain a failure, discovered at
// the worst possible moment by whoever is least able to investigate it.
//
// The framework enforces the same structural rules at startup, through the same
// lookup, so a theme cannot pass here and be refused in somebody's application, or
// the other way round. One check is stricter here than at startup: the flash check
// renders the layout, which startup does not do, so a theme that fails it still
// boots and simply loses its flash messages.
package themetest

import (
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"testing"

	"github.com/the-maldridge/webapp/internal/themeassets"
	"github.com/the-maldridge/webapp/internal/themeblocks"
	"github.com/the-maldridge/webapp/tmpl"
)

// Namespace is the namespace a theme's required templates are named in, and the
// namespace the framework mounts the active theme as. It is exported so that a
// theme in another module can qualify the names it declares rather than writing
// "@core/" from memory, and the core's own tests assert every registered theme's
// entries use it, so the two cannot disagree quietly.
const Namespace = "core"

// Excused lists templates that are shipped but not required, because they are
// extended by a required template rather than rendered. errors/base.p2 is the
// shared error skeleton, compiled through its three children.
var Excused = map[string]bool{
	"errors/base.p2": true,
}

// Check runs every contract rule against one theme and reports each failure with
// the theme's name, so a suite covering several themes names the offender rather
// than the rule.
func Check(t *testing.T, name string, tree fs.FS, static fs.FS, required []string) {
	t.Helper()

	if tree == nil {
		t.Errorf("%s: theme has no template tree", name)
		return
	}

	t.Run(name+"/required-qualified", func(t *testing.T) {
		checkQualified(t, name, required)
	})
	t.Run(name+"/required-present", func(t *testing.T) {
		checkPresent(t, name, tree, required)
	})
	t.Run(name+"/required-compile", func(t *testing.T) {
		checkCompile(t, name, tree, required)
	})
	t.Run(name+"/nothing-unverified", func(t *testing.T) {
		checkNothingUnverified(t, name, tree, required)
	})
	t.Run(name+"/blocks-published", func(t *testing.T) {
		checkBlocks(t, name, tree)
	})
	if static != nil {
		t.Run(name+"/stylesheets-resolve", func(t *testing.T) {
			checkStylesheets(t, name, tree, static)
		})
	}
	t.Run(name+"/flash-rendered", func(t *testing.T) {
		checkFlash(t, name, tree)
	})
	t.Run(name+"/sign-in-options", func(t *testing.T) {
		for _, problem := range signInProblems(name, tree) {
			t.Error(problem)
		}
	})
	t.Run(name+"/names-preferred", func(t *testing.T) {
		for _, problem := range nameProblems(name, tree) {
			t.Error(problem)
		}
	})
}

// Flash mirrors the template-visible fields of auth.Flash, which a theme reads
// as flash.Kind and flash.Message. It is a copy rather than an import because
// this package depends only on tmpl and the standard library; the core's tests
// assert the two have the same fields, so the copy cannot quietly drift.
type Flash struct {
	Kind    string
	Message string
}

// FlashKinds are the kinds a theme is expected to tell apart, the values of
// auth.FlashInfo, FlashSuccess, FlashWarning, and FlashError. The core's tests
// assert the two lists agree.
var FlashKinds = []string{"info", "success", "warning", "error"}

// flashProbe is the message checkFlash renders. It carries markup so that the
// same render shows whether the theme escapes the message.
const (
	flashProbe        = `themetest-flash <b>probe</b>`
	flashProbeEscaped = `themetest-flash &lt;b&gt;probe&lt;/b&gt;`
	flashProbeRaw     = `<b>probe</b>`
)

// checkFlash asserts the base layout renders a pending flash message, escaped,
// in a way that depends on its kind.
//
// This is the failure the other checks cannot see, because it is a template
// variable rather than a template or a block: the framework takes the flash on
// the next render, which clears its cookie, whether or not the layout prints
// it. A layout without it compiles, publishes every block, and loses every
// message an application sets, and the page looks finished.
//
// The message is checked for escaping because it is often built from user
// input ("Deleted <title>"), so a theme that marks it safe has an injection
// hole. The kind is checked only for having some effect: whether a theme shows
// it with a class, an icon, or a word is the theme's choice, but rendering all
// four identically leaves an error looking like a success.
func checkFlash(t *testing.T, name string, tree fs.FS) {
	t.Helper()

	for _, problem := range flashProblems(name, tree) {
		t.Error(problem)
	}
}

// flashProblems is checkFlash's judgment, returned rather than reported so that
// the check's own tests can assert what it refuses and why.
func flashProblems(name string, tree fs.FS) []string {
	reg := tmpl.New()
	if err := reg.Mount(Namespace, tree); err != nil {
		return []string{fmt.Sprintf("theme %q: Mount: %v", name, err)}
	}
	r, err := tmpl.NewRenderer(reg)
	if err != nil {
		return []string{fmt.Sprintf("theme %q: NewRenderer: %v", name, err)}
	}
	base := "@" + Namespace + "/base.p2"

	without, err := r.RenderString(base, map[string]any{})
	if err != nil {
		return []string{fmt.Sprintf("theme %q: rendering %s with no flash: %v", name, base, err)}
	}

	// Each failure is collected per kind and reported once, naming the kinds,
	// because a theme that drops the message usually drops it for all four.
	var problems []string
	byKind := map[string]string{}
	var unescaped, missing []string
	for _, kind := range FlashKinds {
		out, err := r.RenderString(base, map[string]any{
			"flash": Flash{Kind: kind, Message: flashProbe},
		})
		if err != nil {
			problems = append(problems, fmt.Sprintf("theme %q: rendering %s with a %q flash: %v", name, base, kind, err))
			continue
		}
		switch {
		case strings.Contains(out, flashProbeRaw):
			unescaped = append(unescaped, kind)
		case !strings.Contains(out, flashProbeEscaped):
			missing = append(missing, kind)
		}
		byKind[kind] = out
	}
	if len(unescaped) > 0 {
		problems = append(problems, fmt.Sprintf("theme %q: %s renders flash.Message unescaped (kinds: %s); "+
			"a message built from user input then injects markup into every page that shows it",
			name, base, strings.Join(unescaped, ", ")))
	}
	if len(missing) > 0 {
		problems = append(problems, fmt.Sprintf("theme %q: %s does not render flash.Message (kinds: %s); "+
			"the framework takes the flash on the next render whether or not the page prints it, so every "+
			"message an application sets with App.Flash is lost",
			name, base, strings.Join(missing, ", ")))
	}

	// Comparing kinds says nothing more when a render failed or the flash
	// changed nothing at all; both are reported above.
	if len(byKind) != len(FlashKinds) {
		return problems
	}
	for _, out := range byKind {
		if out == without {
			return problems
		}
	}
	distinct := map[string]bool{}
	for _, out := range byKind {
		distinct[out] = true
	}
	if len(distinct) == 1 {
		problems = append(problems, fmt.Sprintf("theme %q: %s renders every flash kind identically; "+
			"flash.Kind (%s) has to change something, or an error looks like a success",
			name, base, strings.Join(FlashKinds, ", ")))
	}
	return problems
}

// checkQualified asserts every required name is absolute in the theme namespace.
//
// A bare name resolves to whichever mounted root came first, so a required entry
// written without the prefix would let the startup check pass against an
// application's copy of the same filename while the theme's own copy was missing
// entirely, which is the one thing the check exists to prevent.
func checkQualified(t *testing.T, name string, required []string) {
	t.Helper()

	if len(required) == 0 {
		t.Error("theme declares no required templates")
	}
	for _, entry := range required {
		ns, _, ok := tmpl.SplitKey(entry)
		if !ok {
			t.Errorf("required entry %q is not namespace-qualified; a bare name resolves to whichever "+
				"mounted root came first, so the check would pass against an application's copy while the "+
				"theme's is missing", entry)
			continue
		}
		if ns != Namespace {
			t.Errorf("required entry %q names namespace %q, not %q; the framework renders against %q, "+
				"so an entry naming anything else is never what a render opens",
				entry, ns, Namespace, Namespace)
		}
	}
}

// checkPresent asserts every required template exists in the tree.
func checkPresent(t *testing.T, name string, tree fs.FS, required []string) {
	t.Helper()

	reg := tmpl.New()
	if err := reg.Mount(Namespace, tree); err != nil {
		t.Fatalf("Mount: %v", err)
	}
	for _, entry := range required {
		if _, found := reg.Lookup("", entry); !found {
			t.Errorf("required template %q is not in theme %q's tree", entry, name)
		}
	}
}

// checkCompile asserts the required set parses, which is what the core does at
// startup. A template that is present but does not parse has exactly the same
// effect as one that is missing: no error page when something goes wrong.
func checkCompile(t *testing.T, name string, tree fs.FS, required []string) {
	t.Helper()

	reg := tmpl.New()
	if err := reg.Mount(Namespace, tree); err != nil {
		t.Fatalf("Mount: %v", err)
	}
	r, err := tmpl.NewRenderer(reg)
	if err != nil {
		t.Fatalf("NewRenderer: %v", err)
	}
	if err := r.Verify(required...); err != nil {
		t.Errorf("theme %q's templates do not compile: %v", name, err)
	}
}

// checkNothingUnverified fails when a template ships without being required or
// explicitly excused.
//
// The required list is short on purpose, so the way it goes stale is a file being
// added and quietly never checked, which is worse than never adding it: the file
// looks covered because it is in the directory.
func checkNothingUnverified(t *testing.T, name string, tree fs.FS, required []string) {
	t.Helper()

	present := map[string]bool{}
	err := fs.WalkDir(tree, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || path.Ext(p) != ".p2" {
			return nil
		}
		present[p] = true
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir: %v", err)
	}

	listed := map[string]bool{}
	for entry := range Excused {
		listed[entry] = true
	}
	for _, entry := range required {
		_, rest, ok := tmpl.SplitKey(entry)
		if !ok {
			continue
		}
		listed[rest] = true
	}

	var missing []string
	for p := range present {
		if !listed[p] {
			missing = append(missing, p)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		t.Errorf("theme %q ships templates nothing verifies; add them to Required or to themetest.Excused: %v",
			name, missing)
	}
}

// checkBlocks asserts every framework layout declares the blocks the framework's
// own templates and an application's templates fill.
//
// The failure this catches is one pongo2 cannot report: a child filling a block
// its parent never declared renders the parent and throws the filled block away,
// with no parse error, no render error, and identical output. The error skeleton
// is the grave case, because all three of its children fill `detail`, and the
// reason for a failure is the entire content of an error page.
//
// Checked here as well as at startup so a theme author sees it in their own test
// binary rather than in somebody's deployment log.
func checkBlocks(t *testing.T, name string, tree fs.FS) {
	t.Helper()

	for _, line := range themeblocks.Missing(tree, themeblocks.Required) {
		t.Errorf("theme %q: %s; a block an application or the framework fills that the parent "+
			"does not declare is dropped silently, with no error at parse or render time", name, line)
	}
}

// checkStylesheets asserts every asset the base layout loads from the framework's
// static root is actually present in the theme's asset tree.
//
// This is the drift that no renderer notices: a base layout referencing an asset
// that was renamed, or in a vendored bundle that was never generated, produces a
// page that renders perfectly and is unstyled. The check reads the layout rather
// than a hardcoded filename precisely so that a theme may organize its own assets
// as it likes.
//
// The core applies the same lookup at startup, over the shared package below, so
// a theme cannot pass here and be refused in somebody's application, or the other
// way round.
func checkStylesheets(t *testing.T, name string, tree fs.FS, static fs.FS) {
	t.Helper()

	src, err := fs.ReadFile(tree, "base.p2")
	if err != nil {
		t.Errorf("theme %q has no base.p2 to read its asset links from: %v", name, err)
		return
	}

	prefix := "/static/" + Namespace + "/"
	links := themeassets.Links(string(src), prefix)
	if len(links) == 0 {
		t.Errorf("theme %q's base.p2 loads no asset below %s; a theme is expected to "+
			"provide its own styling, and a page that ships unstyled by accident is indistinguishable "+
			"from one that does it on purpose", name, prefix)
		return
	}

	for _, target := range links {
		if _, err := fs.Stat(static, strings.TrimPrefix(target, prefix)); err != nil {
			t.Errorf("theme %q's base.p2 loads %q, which its asset tree does not contain (%v); "+
				"if the bundle is generated rather than committed, run go generate ./...", name, target, err)
		}
	}
}
