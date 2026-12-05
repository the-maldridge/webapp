// Examples for the test harness. None of these carry an Output comment, which
// means "go test" compiles them and never runs them. That is deliberate: a test
// helper's documentation is exactly as good as its ability to be called, and a
// signature that moved turns these into build failures rather than into tests that
// pass for the wrong reason.
package webapptest_test

import (
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"testing"

	"github.com/the-maldridge/authware"

	"github.com/the-maldridge/webapp"
	"github.com/the-maldridge/webapp/auth"
	"github.com/the-maldridge/webapp/webapptest"
)

// testT stands in for the *testing.T a test would pass. It is never called with
// one: an example without an Output comment is compiled and not run, so nothing
// here reports a failure or fails to clean up.
func testT() *testing.T { return &testing.T{} }

func ExampleNewApp() {
	a := webapptest.NewApp(testT())
	defer a.Close()

	// The database is a file in a temporary directory, migrated before the test
	// starts and deleted by t.Cleanup, so a suite never leaves a database in the
	// source tree or shares one between two tests. Nothing here binds a port:
	// requests go straight to the handler.
	a.Route("/ui/task", func(r webapp.Router) {
		r.Get("/", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintln(w, "hello")
		})
	})

	resp := a.Get("/ui/task/")
	if resp.StatusCode != http.StatusOK {
		// Body reads the response for a failure message, which is the difference
		// between "status 500" and a stack trace in the test report.
		panic(webapptest.Body(testT(), resp))
	}
}

func ExampleApp_InstallAuth() {
	a := webapptest.NewApp(testT())
	defer a.Close()

	// InstallAuth builds a real service over the application's own database and
	// runs it through the real middleware, session codec, and CSRF check. A test
	// that passes against a stub has proven the stub agrees with the
	// implementation by accident.
	svc := a.InstallAuth(auth.WithSessionKey("a-test-key-long-enough-to-be-accepted"))

	a.Account("alice", "correct horse battery staple", "tasks:view")

	// Account returns the row, so a test can assert on what it made as well as on
	// what the application does with it.
	_ = svc
}

func ExampleApp_SignIn() {
	a := webapptest.NewApp(testT())
	defer a.Close()

	a.InstallAuth()
	a.Account("alice", "correct horse battery staple", "tasks:view")

	a.Route("/ui/task", func(r webapp.Router) {
		gate := a.RequireLogin()
		r.Handle("/", gate(http.NotFoundHandler()))
	})

	// SignIn gives the client a real session cookie, which is what a route guard
	// checks. The cheaper testas package stamps an identity into a context, which
	// does not satisfy a guard, by design.
	a.SignIn("alice")
	resp := a.Get("/ui/task/")
	fmt.Println(resp.StatusCode)

	// SignOut ends the session, which is how a test shows that a logout actually
	// cleared something rather than the route having been open all along.
	a.SignOut()
}

func ExampleApp_PostForm() {
	a := webapptest.NewApp(testT())
	defer a.Close()

	a.InstallAuth()
	a.Account("alice", "correct horse battery staple", "tasks:edit")
	a.SignIn("alice")

	a.Route("/ui/task", func(r webapp.Router) {
		r.PostErr("/new", func(w http.ResponseWriter, r *http.Request) error {
			title, err := webapp.FormString(r, "title")
			if err != nil {
				return err
			}
			fmt.Println(title)
			// The framework's own redirect helper, so the status and the header
			// are set the way every other write in the application sets them.
			a.SeeOther(w, r, "/ui/task/")
			return nil
		})
	})

	// PostForm carries the CSRF token for the signed-in identity, which is what a
	// form post needs. PostFormNoCSRF is the deliberate exception, for the test
	// that asserts the check fires.
	resp := a.PostFormValues("/ui/task/new", url.Values{"title": []string{"write it down"}})

	// The client does not follow redirects, because the framework's answer to a
	// successful write is a 303 and a helper that followed it silently would turn
	// "create redirects to the list" into a test of the list page.
	fmt.Println(resp.StatusCode, resp.Header.Get("Location"))

	followed := a.Follow(resp)
	fmt.Println(followed.Request.URL.Path)
}

func ExampleApp_CSRFToken() {
	a := webapptest.NewApp(testT())
	defer a.Close()
	a.InstallAuth()

	// A request built by hand needs the token the middleware expects. Everything
	// else about a hand-built request is the point of building it that way.
	token := a.CSRFToken()
	_ = token
}

func ExampleApp_Serve() {
	a := webapptest.NewApp(testT())
	a.InstallAuth()

	// A WebSocket handler hijacks the connection, which the in-process client
	// cannot offer, so the test listens on a loopback port. LiveClient shares
	// cookies with Client, so the session SignIn made reaches the server.
	base := a.Serve()
	a.SignIn("alice")
	resp, err := a.LiveClient().Get(base + "/ws")
	if err == nil {
		fmt.Println(resp.StatusCode)
	}
}

// certPrincipal turns a verified client certificate into a principal. The
// mechanism is what an application writes; everything else here is the harness
// arranging the handshake that makes it meaningful.
type certPrincipal struct{}

func (certPrincipal) Name() string { return "hosts" }

func (certPrincipal) AuthCert(r *http.Request) (authware.User, error) {
	chains := auth.VerifiedChains(r)
	if len(chains) == 0 || len(chains[0]) == 0 {
		return authware.User{}, new(authware.ErrUnauthenticated)
	}
	return authware.User{Identity: chains[0][0].Subject.CommonName}, nil
}

func ExampleNewAppTLS() {
	a := webapptest.NewAppTLS(testT())
	a.InstallAuth(auth.WithCertMechanism(certPrincipal{}))
	defer a.Close()

	// The generated authority, the server certificate valid for 127.0.0.1, and
	// verify-if-given client auth are already configured, so one application
	// serves a browser and a certificate-holding agent on the same port. Serve
	// returns an https URL, and the three clients below are the three callers a
	// test of this arrangement needs.
	base := a.Serve()

	agent := a.CertClient("box.example.com")
	resp, err := agent.Post(base+"/api/escrow/update-token", "application/json", nil)
	if err == nil {
		resp.Body.Close()
	}

	// A browser trusts the server and holds nothing of its own.
	browser := a.NoCertClient()
	if _, err := browser.Get(base + "/ui/"); err != nil {
		panic(err)
	}

	// A certificate from an authority this server has never heard of fails the
	// handshake, so the request never reaches a handler. Asserting that is the
	// half of certificate authentication that is otherwise invisible.
	rogue := a.UntrustedCertClient("box.example.com")
	if _, err := rogue.Get(base + "/api/escrow/update-token"); err == nil {
		panic("an untrusted certificate completed the handshake")
	}
}

// ExampleApp_CertSession shows the composition a person with a personal
// certificate uses: the certificate is verified once, buys a session, and the
// rest of the application is ordinary cookies. The machine route keeps asking
// for the certificate on every request.
//
// A minted session freezes its groups at that moment, so a certificate revoked
// afterward keeps its access until the session expires. Shorten
// AUTHWARE_SESSION_LIFETIME on an application that uses this composition.
func ExampleApp_certSession() {
	a := webapptest.NewAppTLS(testT())
	svc := a.InstallAuth(auth.WithCertMechanism(certPrincipal{}))
	defer a.Close()

	a.Route("/ui", func(r webapp.Router) {
		r.Post("/login-cert", func(w http.ResponseWriter, req *http.Request) {
			user, err := certPrincipal{}.AuthCert(req)
			if err != nil {
				http.Error(w, "no usable certificate", http.StatusUnauthorized)
				return
			}
			if err := svc.Issue(w, user); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			a.SeeOther(w, req, "/ui/whereami")
		})
		r.Get("/whereami", r.RequireLogin(func(w http.ResponseWriter, req *http.Request) {
			user, _ := auth.UserFrom(req)
			fmt.Fprintf(w, "hello %s", user.Identity)
		}))
	})
	base := a.Serve()

	// The jar is the session's carrier. CertClient deliberately has none,
	// because a machine principal that kept a browser's CSRF cookie would make
	// a test of the CSRF rules agree with the implementation by accident.
	cert := a.CertClient("person@example.com")
	cert.Jar, _ = cookiejar.New(nil)
	if resp, err := cert.Post(base+"/ui/login-cert", "application/x-www-form-urlencoded", nil); err == nil {
		resp.Body.Close()
	}

	// The cookie now opens human routes...
	if _, err := a.NoCertClient().Get(base + "/ui/whereami"); err != nil {
		panic(err)
	}
	// ...and does not open a machine route, because that guard asks for the
	// credential on the request that uses it.
}
