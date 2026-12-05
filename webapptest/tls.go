package webapptest

import (
	"crypto/tls"
	"net/http"
	"testing"

	"github.com/the-maldridge/webapp"
	"github.com/the-maldridge/webapp/internal/tlsfixtures"
)

// TLS in a test is a certificate problem and a port problem at once, so this
// file settles both the way NewApp settles the database: generate everything,
// bind an ephemeral loopback port, and hand the test a client that already knows
// whom to trust.
//
// The certificates are generated rather than committed, and the handshake is
// real rather than assembled, for the same reason testas cannot satisfy a route
// guard: a fabricated r.TLS field asserts that the code parses a structure the
// test made up, including trusting a chain that never verified, which is the
// exact defect certificate authentication exists to prevent.

// NewAppTLS builds a test application that terminates TLS.
//
// It is NewApp plus a generated certificate authority, a server certificate
// valid for 127.0.0.1, and client authentication set to verify-if-given, which
// is the mode that lets one application serve both a browser and a
// certificate-holding agent. Serve then returns an https URL, and LiveClient,
// CertClient, and UntrustedCertClient are the three kinds of caller a test
// needs: one that trusts the server and holds nothing, one that holds a
// certificate this server issued, and one that holds a certificate from an
// authority this server has never heard of.
//
// Options are applied after the TLS defaults, so a test that wants
// require-and-verify, or its own keypair, says so and gets it.
func NewAppTLS(t *testing.T, opts ...webapp.Option) *App {
	t.Helper()

	fixture := tlsfixtures.New(t)
	base := []webapp.Option{
		webapp.WithTLS(fixture.ServerCertFile, fixture.ServerKeyFile),
		webapp.WithTLSClientCAs(fixture.CAFile),
		webapp.WithTLSClientAuth(webapp.TLSClientAuthVerifyIfGiven),
	}

	a := NewApp(t, append(base, opts...)...)
	a.tlsFix = fixture
	return a
}

// TLSCAFile returns the PEM bundle of the authority a TLS test application
// serves under, for a test assembling its own transport. It is empty for an
// application built by NewApp.
func (a *App) TLSCAFile() string {
	if a.tlsFix == nil {
		return ""
	}
	return a.tlsFix.CAFile
}

// CertClient returns a client for the server Serve started, presenting a client
// certificate with the given common name issued by the application's own
// authority, and trusting that authority for the server.
//
// It carries no cookies, which is deliberate. A client that authenticates with a
// certificate is a machine, and a machine that keeps a browser's CSRF cookie
// would make a test of the CSRF rules agree with the implementation by accident.
// A test that wants both a session and a certificate asks for the session with
// the ordinary client and then moves the cookie itself.
//
// Serve must have been called: an in-process client has no handshake, and a
// certificate means nothing without one.
func (a *App) CertClient(commonName string) *http.Client {
	a.T.Helper()

	fixture := a.mustTLS("CertClient")
	return a.liveClient(fixture.TLSConfig(a.T, commonName), false)
}

// UntrustedCertClient returns a client presenting a certificate signed by an
// authority this application does not trust.
//
// It exists so a test can assert the failure, which is the half of certificate
// authentication that is easy to get wrong and impossible to notice: an
// application that reads the subject out of a certificate nobody vouched for
// answers a legitimate-looking request from anyone who can produce a file.
func (a *App) UntrustedCertClient(commonName string) *http.Client {
	a.T.Helper()

	fixture := a.mustTLS("UntrustedCertClient")
	if a.untrustedFix == nil {
		a.untrustedFix = tlsfixtures.New(a.T)
	}
	// Trust the server's authority, present the rogue one: the point is a
	// certificate the server rejects, not a client that cannot check the
	// server.
	cfg := a.untrustedFix.TLSConfig(a.T, commonName)
	cfg.RootCAs = tlsfixtures.NoCertTLSConfig(a.T, fixture).RootCAs
	return a.liveClient(cfg, false)
}

// NoCertClient returns a client that trusts the application's server
// certificate and presents no client certificate, which is a browser.
func (a *App) NoCertClient() *http.Client {
	a.T.Helper()

	fixture := a.mustTLS("NoCertClient")
	return a.liveClient(tlsfixtures.NoCertTLSConfig(a.T, fixture), true)
}

// mustTLS fails the test with a named remedy when the application was built
// without TLS, which is the common mistake behind every confusing failure here.
func (a *App) mustTLS(caller string) *tlsfixtures.Tree {
	a.T.Helper()

	if a.tlsFix == nil {
		a.T.Fatalf("%s needs a TLS application: build it with webapptest.NewAppTLS", caller)
	}
	if a.live == "" {
		a.T.Fatalf("%s needs a server: call Serve first, since a certificate is only meaningful across a handshake", caller)
	}
	return a.tlsFix
}

// liveClient builds a client for the live server around a TLS configuration.
// The jar is shared with the in-process client only when cookies are wanted,
// and the redirect behaviour matches Client's: a helper that followed the
// framework's 303 would turn an assertion about the redirect into a test of the
// page it landed on.
func (a *App) liveClient(cfg *tls.Config, withCookies bool) *http.Client {
	c := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if withCookies {
		c.Jar = sharedJar{a: a}
	}
	if cfg != nil {
		c.Transport = &http.Transport{TLSClientConfig: cfg}
	}
	return c
}
