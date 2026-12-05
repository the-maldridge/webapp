package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/the-maldridge/authware"
)

// The tests in this file fabricate the handshake state on a request, which is
// the opposite of what webapptest's TLS helpers do, and both halves are needed.
// A real handshake is the only way to prove that crypto/tls populates
// VerifiedChains for a trusted chain and leaves it empty for a certificate
// nobody vouched for. Once that is settled, the remaining questions are about
// what this package does with the structure, and those are answered faster and
// more precisely by handing it structures on purpose, including the shapes a
// live handshake will not produce, such as an empty chain or a peer certificate
// with nothing verified behind it.

// stubCertMechanism is a CertMechanism that reports whatever it was built with
// and counts the times it was consulted, which is how a test asserts that the
// verification gate, not the mechanism, is what kept it from being asked.
type stubCertMechanism struct {
	name     string
	identity string
	groups   map[string]struct{}
	err      error

	calls int
}

func (m *stubCertMechanism) Name() string { return m.name }

func (m *stubCertMechanism) AuthCert(r *http.Request) (authware.User, error) {
	m.calls++
	if m.err != nil {
		return authware.User{}, m.err
	}
	return authware.User{Identity: m.identity, Groups: m.groups}, nil
}

// selfSignedCert makes a certificate with a chosen subject and expiry. It is
// self-signed and belongs to no pool: the tests here are about reading a chain,
// not about building one, and the chains that matter are built for real by
// webapptest.
func selfSignedCert(tb testing.TB, commonName string, notAfter time.Time) *x509.Certificate {
	tb.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             notAfter.Add(-24 * time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		tb.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		tb.Fatalf("parse certificate: %v", err)
	}
	return cert
}

// verifiedCertRequest builds a request whose TLS state carries a verified chain
// for a client certificate with the given subject and expiry.
func verifiedCertRequest(method, target string, cert *x509.Certificate) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	req.TLS = &tls.ConnectionState{
		VerifiedChains:   [][]*x509.Certificate{{cert}},
		PeerCertificates: []*x509.Certificate{cert},
	}
	return req
}

func TestVerifiedChainsReadsOnlyVerifiedCerts(t *testing.T) {
	cert := selfSignedCert(t, "box.example.com", time.Now().Add(time.Hour))

	if got := VerifiedChains(httptest.NewRequest(http.MethodGet, "/", nil)); got != nil {
		t.Errorf("plain request: chains = %v, want nil", got)
	}

	unverified := httptest.NewRequest(http.MethodGet, "/", nil)
	unverified.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	if got := VerifiedChains(unverified); got != nil {
		t.Error("a certificate the handshake did not verify is not a chain")
	}

	verified := verifiedCertRequest(http.MethodGet, "/", cert)
	if got := VerifiedChains(verified); len(got) != 1 || len(got[0]) != 1 || got[0][0] != cert {
		t.Errorf("verified request: chains = %v, want the one chain", got)
	}
}

func TestFromCertRefusesUnverifiedPeerCertificate(t *testing.T) {
	mechanism := &stubCertMechanism{name: "hosts", identity: "box"}
	svc := newTestService(t, WithCertMechanism(mechanism))

	cert := selfSignedCert(t, "box.example.com", time.Now().Add(time.Hour))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	// The shape a listener in request-client-cert mode produces: the client
	// sent a certificate, and nothing checked it.
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	if info := svc.resolve(req); info.Via != ViaNone {
		t.Fatalf("via = %v, want none", info.Via)
	}
	if mechanism.calls != 0 {
		t.Errorf("mechanism consulted %d times, want 0: reading an unverified subject is the bug the gate exists for", mechanism.calls)
	}
}

func TestFromCertResolvesVerifiedChain(t *testing.T) {
	expires := time.Now().Add(72 * time.Hour).UTC().Truncate(time.Second)
	cert := selfSignedCert(t, "box.example.com", expires)
	svc := newTestService(t, WithCertMechanism(&stubCertMechanism{
		name:     "hosts",
		identity: "  Box.Example.com ",
		groups:   map[string]struct{}{"POTD:AGENT": {}},
	}))

	info := svc.resolve(verifiedCertRequest(http.MethodPost, "/api/escrow/update-token", cert))
	if info.Via != ViaCert {
		t.Fatalf("via = %v, want cert", info.Via)
	}
	if info.User.Identity != "box.example.com" {
		t.Errorf("identity = %q, want the normalized subject", info.User.Identity)
	}
	if info.User.AuthedBy != "hosts" {
		t.Errorf("AuthedBy = %q, want hosts, so the log says which credential opened the door", info.User.AuthedBy)
	}
	if _, held := info.User.Groups["POTD:AGENT"]; !held {
		t.Errorf("groups = %v, want POTD:AGENT", info.User.Groups)
	}
	if !info.Expires.Equal(expires) {
		t.Errorf("expires = %v, want the leaf's NotAfter %v", info.Expires, expires)
	}
}

func TestViaCertString(t *testing.T) {
	if got := ViaCert.String(); got != "cert" {
		t.Errorf("ViaCert.String() = %q, want cert", got)
	}
}

func TestFromCertSkipsMechanismNamingNobody(t *testing.T) {
	first := &stubCertMechanism{name: "first", identity: "   "}
	second := &stubCertMechanism{name: "second", identity: "box"}
	svc := newTestService(t, WithCertMechanism(first), WithCertMechanism(second))

	cert := selfSignedCert(t, "box", time.Now().Add(time.Hour))
	info := svc.resolve(verifiedCertRequest(http.MethodGet, "/", cert))
	if info.Via != ViaCert || info.User.AuthedBy != "second" {
		t.Fatalf("via = %v AuthedBy = %q, want cert resolved by second", info.Via, info.User.AuthedBy)
	}
	if first.calls != 1 || second.calls != 1 {
		t.Errorf("calls = %d/%d, want each mechanism asked once", first.calls, second.calls)
	}
}

func TestFromCertNilGroupsBecomesEmptySet(t *testing.T) {
	svc := newTestService(t, WithCertMechanism(&stubCertMechanism{name: "hosts", identity: "box"}))

	cert := selfSignedCert(t, "box", time.Now().Add(time.Hour))
	info := svc.resolve(verifiedCertRequest(http.MethodGet, "/", cert))
	if info.User.Groups == nil {
		t.Error("Groups = nil; a handler ranging over it should not have to check")
	}
}

func TestFromCertRecordsMechanismFailure(t *testing.T) {
	svc := newTestService(t, WithCertMechanism(&stubCertMechanism{
		name: "hosts",
		err:  new(authware.ErrUnauthenticated),
	}))

	cert := selfSignedCert(t, "box", time.Now().Add(time.Hour))
	info := svc.resolve(verifiedCertRequest(http.MethodGet, "/", cert))
	if info.Via != ViaNone {
		t.Fatalf("via = %v, want none", info.Via)
	}
	if info.Err == nil {
		t.Error("a refused certificate should be recorded for logs")
	}
}

func TestFromCertIgnoredWithoutMechanisms(t *testing.T) {
	svc := newTestService(t)

	cert := selfSignedCert(t, "box", time.Now().Add(time.Hour))
	if info := svc.resolve(verifiedCertRequest(http.MethodGet, "/", cert)); info.Via != ViaNone {
		t.Fatalf("via = %v, want none: no mechanism, no certificate identity", info.Via)
	}
}

func TestResolveCertIsLastInOrder(t *testing.T) {
	// Each existing credential keeps winning over a certificate, so
	// installing certificate support cannot change what a request that
	// already authenticated resolves to.
	cert := selfSignedCert(t, "box", time.Now().Add(time.Hour))

	t.Run("session wins", func(t *testing.T) {
		svc := newTestService(t, WithCertMechanism(&stubCertMechanism{name: "hosts", identity: "box"}))
		req := sessionRequest(t, http.MethodGet, "/", User{Identity: "ada"})
		req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}

		if info := svc.resolve(req); info.Via != ViaSession || info.User.Identity != "ada" {
			t.Fatalf("via = %v identity = %q, want session as ada", info.Via, info.User.Identity)
		}
	})

	t.Run("basic wins", func(t *testing.T) {
		svc := newTestService(t, WithCertMechanism(&stubCertMechanism{name: "hosts", identity: "box"}))
		mustCreateAccount(t, svc, "ada", testPassword)

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.SetBasicAuth("ada", testPassword)
		req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}

		if info := svc.resolve(req); info.Via != ViaBasic || info.User.Identity != "ada" {
			t.Fatalf("via = %v identity = %q, want basic as ada", info.Via, info.User.Identity)
		}
	})

	t.Run("cert answers when nothing else did", func(t *testing.T) {
		svc := newTestService(t, WithCertMechanism(&stubCertMechanism{name: "hosts", identity: "box"}))

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.SetBasicAuth("ada", "wrong password")
		req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}

		if info := svc.resolve(req); info.Via != ViaCert || info.User.Identity != "box" {
			t.Fatalf("via = %v identity = %q, want cert as box", info.Via, info.User.Identity)
		}
	})
}

func TestCertMechanismsAreTheirOwnList(t *testing.T) {
	svc := newTestService(t, WithCertMechanism(&stubCertMechanism{name: "hosts", identity: "box"}))

	if names := svc.CertMechanisms(); len(names) != 1 || names[0] != "hosts" {
		t.Errorf("certificate mechanisms = %v, want [hosts]", names)
	}
	if !svc.HasCertMechanisms() {
		t.Error("HasCertMechanisms = false")
	}
	// Passwords, tokens, and hosts answer different questions, and a list
	// that mixed them would describe a capability the service does not have.
	if names := svc.Mechanisms(); len(names) != 1 || names[0] != "database" {
		t.Errorf("password mechanisms = %v, want only [database]", names)
	}
	if names := svc.TokenMechanisms(); len(names) != 1 || names[0] != "database" {
		t.Errorf("token mechanisms = %v, want only [database]", names)
	}

	bare := newTestService(t)
	if bare.HasCertMechanisms() {
		t.Error("HasCertMechanisms = true for a service with none installed")
	}
	if _, err := New(newTestDB(t), WithCertMechanism(nil), WithLogger(discardLogger()), withEnv(stubEnv)); err == nil {
		t.Error("WithCertMechanism(nil) should be an error")
	}
}

func TestRequireCertAdmitsOnlyCertificateRequests(t *testing.T) {
	svc := newTestService(t, WithCertMechanism(&stubCertMechanism{name: "hosts", identity: "box"}))

	cert := selfSignedCert(t, "box", time.Now().Add(time.Hour))

	rec := serveWith(svc, svc.RequireCert(), http.MethodGet, "/", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous: status = %d, want 401", rec.Code)
	}

	// A session carrying the certificate's identity is the case this guard
	// exists to refuse: a host principal must hold its key on the request
	// that uses it, not once per session expiry.
	session := sessionRequest(t, http.MethodGet, "/", User{Identity: "box", AuthedBy: "hosts"})
	if rec := serveWith(svc, svc.RequireCert(), http.MethodGet, "/", session); rec.Code != http.StatusUnauthorized {
		t.Errorf("cert-minted session: status = %d, want 401", rec.Code)
	}

	rec = serveWith(svc, svc.RequireCert(), http.MethodGet, "/", verifiedCertRequest(http.MethodGet, "/", cert))
	if rec.Code != http.StatusOK {
		t.Errorf("verified certificate: status = %d, want 200", rec.Code)
	}
}

func TestRequireCertComposesWithRequire(t *testing.T) {
	nobody := newTestService(t, WithCertMechanism(&stubCertMechanism{name: "hosts", identity: "box"}))
	agent := newTestService(t, WithCertMechanism(&stubCertMechanism{
		name:     "hosts",
		identity: "box",
		groups:   map[string]struct{}{"POTD:AGENT": {}},
	}))
	cert := selfSignedCert(t, "box", time.Now().Add(time.Hour))

	chain := func(svc *Service) http.Handler {
		inner := svc.Require(P("potd", "agent"))(okHandler("ok"))
		return svc.Middleware()(svc.RequireCert()(inner))
	}

	if rec := serve(chain(nobody), verifiedCertRequest(http.MethodPost, "/api/escrow/update-token", cert)); rec.Code != http.StatusForbidden {
		t.Errorf("certificate without the grant: status = %d, want 403", rec.Code)
	}
	if rec := serve(chain(agent), verifiedCertRequest(http.MethodPost, "/api/escrow/update-token", cert)); rec.Code != http.StatusOK {
		t.Errorf("certificate with the grant: status = %d, want 200", rec.Code)
	}
}

func TestRequireCertRefusesEverythingWithNoMechanism(t *testing.T) {
	// The correct direction for a misconfiguration to fail in, and the state
	// the web core turns into a startup failure rather than leaving live.
	svc := newTestService(t)
	cert := selfSignedCert(t, "box", time.Now().Add(time.Hour))

	rec := serve(svc.Middleware()(svc.RequireCert()(okHandler("ok"))),
		verifiedCertRequest(http.MethodGet, "/", cert))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

func TestCSRFOnCertificateRequestsDefaultsToChecked(t *testing.T) {
	svc := newTestService(t, WithCertMechanism(&stubCertMechanism{name: "hosts", identity: "box"}))
	if svc.CertCSRFExempt() {
		t.Fatal("the exemption should be off unless an application asks for it")
	}

	cert := selfSignedCert(t, "box", time.Now().Add(time.Hour))
	req := verifiedCertRequest(http.MethodPost, "/api/thing", cert)
	// The agent that keeps no cookies is unaffected by the default, which is
	// why potd-style machine clients need no exemption.
	if rec := serve(svc.Middleware()(svc.CSRFMiddleware()(okHandler("ok"))), req); rec.Code != http.StatusOK {
		t.Errorf("certificate with no CSRF cookie: status = %d, want 200", rec.Code)
	}

	// With the cookie present, the check is on, so a token is required.
	req = verifiedCertRequest(http.MethodPost, "/api/thing", cert)
	req.AddCookie(&http.Cookie{Name: DefaultCSRFName, Value: "some-token"})
	if rec := serve(svc.Middleware()(svc.CSRFMiddleware()(okHandler("ok"))), req); rec.Code != http.StatusForbidden {
		t.Errorf("certificate with the cookie and no token: status = %d, want 403", rec.Code)
	}
}

func TestCSRFCertExemptionWhenOptedIn(t *testing.T) {
	svc := newTestService(t,
		WithCertMechanism(&stubCertMechanism{name: "hosts", identity: "box"}),
		WithCertCSRFExemption(),
	)
	if !svc.CertCSRFExempt() {
		t.Fatal("CertCSRFExempt = false after asking for the exemption")
	}

	cert := selfSignedCert(t, "box", time.Now().Add(time.Hour))
	req := verifiedCertRequest(http.MethodPost, "/api/thing", cert)
	req.AddCookie(&http.Cookie{Name: DefaultCSRFName, Value: "some-token"})
	if rec := serve(svc.Middleware()(svc.CSRFMiddleware()(okHandler("ok"))), req); rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 under the exemption", rec.Code)
	}

	// The exemption speaks about certificates only: a session still needs a
	// token, and that is the property that makes asking for it safe.
	session := sessionRequest(t, http.MethodPost, "/ui/thing", User{Identity: "ada"})
	if rec := serve(svc.Middleware()(svc.CSRFMiddleware()(okHandler("ok"))), session); rec.Code != http.StatusForbidden {
		t.Errorf("session without a token: status = %d, want 403", rec.Code)
	}
}

// serveWith runs one request through the service middleware plus one more
// layer, which is the shape every guard in this package is used in.
func serveWith(svc *Service, layer func(http.Handler) http.Handler, method, target string, req *http.Request) *httptest.ResponseRecorder {
	if req == nil {
		req = httptest.NewRequest(method, target, nil)
	}
	return serve(svc.Middleware()(layer(okHandler("ok"))), req)
}
