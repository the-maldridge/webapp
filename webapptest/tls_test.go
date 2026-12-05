package webapptest_test

import (
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/the-maldridge/authware"
	"github.com/the-maldridge/webapp"
	"github.com/the-maldridge/webapp/auth"
	"github.com/the-maldridge/webapp/webapptest"
)

// These tests perform the handshake. Everything they assert, from "a certificate
// this server issued opens the machine route" to "a certificate from an authority
// it has never heard of never reaches the handler", depends on crypto/tls having
// populated VerifiedChains, and the only way to know that field means what the
// code assumes it means is to make a real handshake populate it.

// hostPrincipal is the mechanism these tests install: a verified certificate's
// subject common name is the principal, which stands in for what potd does with
// the first label of a host certificate.
type hostPrincipal struct{}

func (hostPrincipal) Name() string { return "test-hosts" }

func (hostPrincipal) AuthCert(r *http.Request) (authware.User, error) {
	chains := auth.VerifiedChains(r)
	if len(chains) == 0 || len(chains[0]) == 0 {
		return authware.User{}, new(authware.ErrUnauthenticated)
	}
	name := chains[0][0].Subject.CommonName
	if name == "" {
		return authware.User{}, new(authware.ErrUnauthenticated)
	}
	return authware.User{Identity: name, Groups: map[string]struct{}{"POTD:AGENT": {}}}, nil
}

// agentApp builds a TLS application whose machine routes are behind the
// certificate guard, and reports through the returned flag whether the guarded
// handler ever ran, which is the assertion a refused caller needs.
func agentApp(t *testing.T, opts ...webapp.Option) (*webapptest.App, string, *atomic.Bool) {
	t.Helper()

	a := webapptest.NewAppTLS(t, opts...)
	a.InstallAuth(auth.WithCertMechanism(hostPrincipal{}))

	ran := &atomic.Bool{}
	agent := func(w http.ResponseWriter, req *http.Request) {
		ran.Store(true)
		user, ok := auth.UserFrom(req)
		if !ok {
			http.Error(w, "the guard passed with no identity", http.StatusInternalServerError)
			return
		}
		fmt.Fprintf(w, "accepted for %s", user.Identity)
	}
	a.Route("/api", func(r webapp.Router) {
		r.Post("/escrow/update-token", r.RequireCert(agent))
		r.Get("/agent/whoami", r.RequireCert(agent))
	})
	return a, a.Serve(), ran
}

func TestServeReturnsHTTPSScheme(t *testing.T) {
	a, base, _ := agentApp(t)
	defer a.Close()

	if !strings.HasPrefix(base, "https://") {
		t.Fatalf("base URL = %q, want an https URL for a TLS application", base)
	}
}

func TestUntrustworthyCallersNeverReachTheRouter(t *testing.T) {
	a, base, ran := agentApp(t)
	defer a.Close()

	// The default root set does not include the generated authority, and a
	// test that "worked" with a client configured to skip verification would
	// be a test of nothing.
	_, err := (&http.Client{}).Get(base + "/api/agent/whoami")
	if err == nil {
		t.Error("a client trusting the public roots completed the handshake against a private authority")
	}

	// Plaintext to a TLS port is answered by net/http itself with a 400, and
	// the client reports no error, so the assertion has to be about the
	// response rather than about the request failing.
	resp, err := (&http.Client{}).Get(strings.Replace(base, "https://", "http://", 1) + "/api/agent/whoami")
	if err != nil {
		t.Logf("plaintext request errored instead: %v", err)
	} else {
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("plaintext request: status = %d, want 400 from the TLS listener itself", resp.StatusCode)
		}
	}
	if ran.Load() {
		t.Error("a guarded handler ran for a caller that never completed a handshake")
	}
}

func TestTrustedCertificateSatisfiesRequireCert(t *testing.T) {
	a, base, ran := agentApp(t)
	defer a.Close()

	resp, err := a.CertClient("box.example.com").Post(base+"/api/escrow/update-token",
		"application/json", strings.NewReader(`{"Host":"box"}`))
	if err != nil {
		t.Fatalf("post with a trusted certificate: %v", err)
	}

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body: %s", resp.StatusCode, webapptest.Body(t, resp))
	}
	if !ran.Load() {
		t.Error("the guarded handler did not run")
	}
	if !strings.Contains(webapptest.Body(t, resp), "box.example.com") {
		t.Error("the mechanism's identity did not reach the handler")
	}
}

func TestNoCertificateIsRefused(t *testing.T) {
	a, base, ran := agentApp(t)
	defer a.Close()

	resp, err := a.NoCertClient().Get(base + "/api/agent/whoami")
	if err != nil {
		t.Fatalf("request with no certificate: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	}
	if ran.Load() {
		t.Error("the guarded handler ran without a certificate")
	}
}

func TestUntrustedCertificateNeverReachesTheHandler(t *testing.T) {
	a, base, ran := agentApp(t)
	defer a.Close()

	// The point is that the rejection happens below the application. A
	// mechanism reading PeerCertificates instead of VerifiedChains would find a
	// well-formed subject here and accept it, and every other test in this file
	// would still pass.
	_, err := a.UntrustedCertClient("box.example.com").Get(base + "/api/agent/whoami")
	if err == nil {
		t.Fatal("a certificate from an unknown authority completed the handshake")
	}
	if ran.Load() {
		t.Error("the guarded handler ran for a certificate nobody vouched for")
	}
}

func TestCertClientKeepsNoCookies(t *testing.T) {
	a, _, _ := agentApp(t)
	defer a.Close()

	// A machine client holding a browser's CSRF cookie is how a CSRF test ends
	// up agreeing with the implementation by accident.
	if client := a.CertClient("box.example.com"); client.Jar != nil {
		t.Error("CertClient carries a cookie jar; a machine principal should not")
	}
	if client := a.NoCertClient(); client.Jar == nil {
		t.Error("NoCertClient stands for a browser and should share the test's cookies")
	}
}

// TestCertificateMintedSessionOpensHumanRoutesNotMachineRoutes is the whole
// composition a person with a personal certificate uses, in one test: the
// certificate buys a session, the session works on ordinary routes, and neither
// reaches a machine route without the certificate on the connection.
func TestCertificateMintedSessionOpensHumanRoutesNotMachineRoutes(t *testing.T) {
	a := webapptest.NewAppTLS(t)
	svc := a.InstallAuth(auth.WithCertMechanism(hostPrincipal{}))

	// The login handler is the composition an application writes: ask the
	// mechanism what the certificate means, issue a session for that identity,
	// and redirect. Everything after it is an ordinary cookie.
	a.Route("/ui", func(r webapp.Router) {
		r.Post("/login-cert", func(w http.ResponseWriter, req *http.Request) {
			user, err := hostPrincipal{}.AuthCert(req)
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
	a.Route("/api", func(r webapp.Router) {
		r.Get("/agent/whoami", r.RequireCert(func(w http.ResponseWriter, req *http.Request) {
			user, _ := auth.UserFrom(req)
			fmt.Fprintf(w, "agent %s", user.Identity)
		}))
	})
	base := a.Serve()
	defer a.Close()

	cert := a.CertClient("person@example.com")
	// The browser's jar is what turns a one-shot certificate into a session;
	// CertClient deliberately has none, so the test supplies one. It stays a
	// real jar rather than the harness's shared one because these cookies belong
	// to the loopback host, and every later request here is a live one.
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	cert.Jar = jar

	resp, err := cert.Post(base+"/ui/login-cert", "application/x-www-form-urlencoded", nil)
	if err != nil {
		t.Fatalf("certificate login: %v", err)
	}
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login status = %d, want 303, body: %s", resp.StatusCode, webapptest.Body(t, resp))
	}
	resp.Body.Close()

	withSession := a.NoCertClient()
	withSession.Jar = jar

	resp, err = withSession.Get(base + "/ui/whereami")
	if err != nil {
		t.Fatalf("session request: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("human route with the minted session: status = %d, body: %s",
			resp.StatusCode, webapptest.Body(t, resp))
	}
	if !strings.Contains(webapptest.Body(t, resp), "person@example.com") {
		t.Error("the session did not carry the certificate's identity")
	}

	// The same cookie, on a connection with no certificate, does not open the
	// machine route.
	resp, err = withSession.Get(base + "/api/agent/whoami")
	if err != nil {
		t.Fatalf("session request to the machine route: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("session without a certificate: status = %d, want 401", resp.StatusCode)
	}
}

func TestRequireAndVerifyRefusesCallersWithNoCertificate(t *testing.T) {
	a, base, ran := agentApp(t, webapp.WithTLSClientAuth(webapp.TLSClientAuthRequireAndVerify))
	defer a.Close()

	// The default is verify-if-given, which is what lets a browser and an agent
	// share a port. A caller's own option is honoured all the way down to the
	// handshake, where nothing reaches the router at all.
	_, err := a.NoCertClient().Get(base + "/api/agent/whoami")
	if err == nil {
		t.Fatal("require-and-verify let a caller with no certificate through the handshake")
	}
	if ran.Load() {
		t.Error("the guarded handler ran")
	}

	resp, err := a.CertClient("box.example.com").Get(base + "/api/agent/whoami")
	if err != nil {
		t.Fatalf("request with a certificate under require-and-verify: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
}

func TestTLSCAFileOnlyForTLSApplications(t *testing.T) {
	plain := webapptest.NewApp(t)
	defer plain.Close()
	if got := plain.TLSCAFile(); got != "" {
		t.Errorf("TLSCAFile = %q for an application with no TLS", got)
	}

	tlsApp := webapptest.NewAppTLS(t)
	defer tlsApp.Close()
	if got := tlsApp.TLSCAFile(); !strings.HasSuffix(got, "ca.pem") {
		t.Errorf("TLSCAFile = %q, want the generated authority", got)
	}
}

func TestLiveClientSharesCookiesOverTLS(t *testing.T) {
	a := webapptest.NewAppTLS(t)
	a.InstallAuth()
	a.Account("alice", "correct horse battery staple", "tasks:view")

	a.Route("/ui", func(r webapp.Router) {
		r.Get("/whereami", r.RequireLogin(func(w http.ResponseWriter, req *http.Request) {
			user, _ := auth.UserFrom(req)
			fmt.Fprintf(w, "hello %s", user.Identity)
		}))
	})
	base := a.Serve()
	defer a.Close()

	// SignIn drives the in-process client; LiveClient reaches the same session
	// over the handshake, which is what makes a TLS test and a plain test read
	// the same.
	a.SignIn("alice")
	resp, err := a.LiveClient().Get(base + "/ui/whereami")
	if err != nil {
		t.Fatalf("live request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body: %s", resp.StatusCode, webapptest.Body(t, resp))
	}
}
