package webapp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/the-maldridge/webapp/internal/tlsfixtures"
)

func TestTLSOffUnlessConfigured(t *testing.T) {
	c, err := newConfig(emptyEnv())
	if err != nil {
		t.Fatal(err)
	}
	if c.TLS != nil {
		t.Fatalf("an application that mentions no TLS variable must have no TLS configuration, got %+v", c.TLS)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("plain HTTP is valid: %v", err)
	}
	if a := newTestApp(t); a.tlsConfig != nil {
		t.Error("a test application must not be given a TLS configuration")
	}
}

func TestParseTLSClientAuth(t *testing.T) {
	for _, tc := range []struct {
		in      string
		want    TLSClientAuth
		wantErr bool
	}{
		{in: "none", want: TLSClientAuthNone},
		{in: "request", want: TLSClientAuthRequest},
		{in: "verify-if-given", want: TLSClientAuthVerifyIfGiven},
		{in: "require-and-verify", want: TLSClientAuthRequireAndVerify},
		{in: "  REQUIRE-AND-VERIFY ", want: TLSClientAuthRequireAndVerify},
		// A mode that silently became "none" would turn a certificate
		// requirement off while looking configured, so near-misses are
		// refused rather than guessed at.
		{in: "verify_if_given", wantErr: true},
		{in: "require_and_verify", wantErr: true},
		{in: "required", wantErr: true},
		{in: "yes", wantErr: true},
		{in: "", wantErr: true},
	} {
		got, err := parseTLSClientAuth(tc.in)
		switch {
		case tc.wantErr && err == nil:
			t.Errorf("parseTLSClientAuth(%q) accepted, got %q", tc.in, got)
		case !tc.wantErr && err != nil:
			t.Errorf("parseTLSClientAuth(%q): %v", tc.in, err)
		case !tc.wantErr && got != tc.want:
			t.Errorf("parseTLSClientAuth(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestTLSOptionsValidateArguments(t *testing.T) {
	if err := WithTLS("cert.pem", "")(&Config{}); err == nil {
		t.Error("a key is required")
	}
	if err := WithTLS("", "key.pem")(&Config{}); err == nil {
		t.Error("a certificate is required")
	}
	if err := WithTLSClientCAs("")(&Config{}); err == nil {
		t.Error("an empty authority path is not a trust anchor")
	}
	if err := WithTLSClientCAs()(&Config{}); err == nil {
		t.Error("at least one authority path is required")
	}
	if err := WithTLSClientAuth("whenever")(&Config{}); err == nil {
		t.Error("an unknown client-auth mode must be refused")
	}

	c := &Config{}
	if err := WithTLS("cert.pem", "key.pem")(c); err != nil {
		t.Fatal(err)
	}
	if err := WithTLSClientAuth(TLSClientAuthVerifyIfGiven)(c); err != nil {
		t.Fatal(err)
	}
	if c.TLS == nil || c.TLS.CertFile != "cert.pem" || c.TLS.KeyFile != "key.pem" {
		t.Fatalf("WithTLS did not record the keypair: %+v", c.TLS)
	}
	if c.TLS.ClientAuth != TLSClientAuthVerifyIfGiven {
		t.Errorf("client auth = %q, want %q", c.TLS.ClientAuth, TLSClientAuthVerifyIfGiven)
	}
}

// TestServerTLSConfigMapsModes checks the translation from the words an
// operator writes to the constants crypto/tls acts on. Every mode is worth
// naming because a mode wired to the wrong constant is invisible: the server
// starts, and either asks for certificates it does not check or refuses clients
// it should have served.
func TestServerTLSConfigMapsModes(t *testing.T) {
	tree := tlsfixtures.New(t)

	for _, tc := range []struct {
		in   TLSClientAuth
		want tls.ClientAuthType
	}{
		{in: "", want: tls.NoClientCert},
		{in: TLSClientAuthNone, want: tls.NoClientCert},
		{in: TLSClientAuthRequest, want: tls.RequestClientCert},
		{in: TLSClientAuthVerifyIfGiven, want: tls.VerifyClientCertIfGiven},
		{in: TLSClientAuthRequireAndVerify, want: tls.RequireAndVerifyClientCert},
	} {
		cfg := &Config{TLS: &TLSConfig{
			CertFile:   tree.ServerCertFile,
			KeyFile:    tree.ServerKeyFile,
			ClientAuth: tc.in,
		}}
		if tc.in.needsClientCAs() {
			cfg.TLS.ClientCAFiles = []string{tree.CAFile}
		}

		got, err := cfg.serverTLSConfig()
		if err != nil {
			t.Fatalf("mode %q: %v", tc.in, err)
		}
		if got.ClientAuth != tc.want {
			t.Errorf("mode %q mapped to ClientAuth %v, want %v", tc.in, got.ClientAuth, tc.want)
		}
		if len(got.Certificates) != 1 {
			t.Errorf("mode %q: want the loaded keypair, got %d certificates", tc.in, len(got.Certificates))
		}
		if got.MinVersion != tls.VersionTLS12 {
			t.Errorf("mode %q: minimum version is %v, want TLS 1.2", tc.in, got.MinVersion)
		}
		if tc.in.needsClientCAs() && got.ClientCAs == nil {
			t.Errorf("mode %q: verifying client certificates needs a pool", tc.in)
		}
		if !tc.in.needsClientCAs() && got.ClientCAs != nil {
			t.Errorf("mode %q: a server that does not verify clients should hold no pool", tc.in)
		}
	}
}

func TestServerTLSConfigRejectsBadMaterial(t *testing.T) {
	tree := tlsfixtures.New(t)
	other := tlsfixtures.New(t)
	dir := filepath.Dir(tree.CAFile)

	// A key belonging to a different keypair than the certificate: the
	// handshake would fail for every client, which is a slow way to report a
	// deployment mistake that is knowable from two files.
	if _, err := (&Config{TLS: &TLSConfig{
		CertFile: tree.ServerCertFile,
		KeyFile:  other.ServerKeyFile,
	}}).serverTLSConfig(); err == nil {
		t.Error("a mismatched certificate and key must be refused at construction")
	}

	if _, err := (&Config{TLS: &TLSConfig{
		CertFile: filepath.Join(dir, "absent-cert.pem"),
		KeyFile:  tree.ServerKeyFile,
	}}).serverTLSConfig(); err == nil {
		t.Error("a missing certificate must be refused at construction")
	}

	// A file that is readable and holds no certificate. The pool this would
	// produce is empty, and an empty pool rejects every client, which is
	// indistinguishable from a client that was misconfigured.
	notACA := filepath.Join(dir, "not-a-ca.pem")
	if err := os.WriteFile(notACA, []byte("just some notes about the deployment\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (&Config{TLS: &TLSConfig{
		CertFile:      tree.ServerCertFile,
		KeyFile:       tree.ServerKeyFile,
		ClientAuth:    TLSClientAuthRequireAndVerify,
		ClientCAFiles: []string{notACA},
	}}).serverTLSConfig(); err == nil {
		t.Error("an authority bundle holding no certificate must be refused")
	}

	// The failure potd shipped with: an unreadable client CA logged as a
	// warning, with the server continuing to run and no client verification
	// configured. Here it is a construction error.
	if _, err := (&Config{TLS: &TLSConfig{
		CertFile:      tree.ServerCertFile,
		KeyFile:       tree.ServerKeyFile,
		ClientAuth:    TLSClientAuthRequireAndVerify,
		ClientCAFiles: []string{filepath.Join(dir, "absent-ca.pem")},
	}}).serverTLSConfig(); err == nil {
		t.Error("an unreadable client CA must be refused at construction, not logged")
	}
}

// TestTLSConfigRejectsImpossibleModes covers the two configurations that look
// plausible in a deployment file and mean nothing: a mode that verifies with
// nothing to verify against, which rejects every client, and authorities
// configured with a mode that never looks at them, which enforces nothing.
func TestTLSConfigRejectsImpossibleModes(t *testing.T) {
	tree := tlsfixtures.New(t)

	for _, mode := range []TLSClientAuth{TLSClientAuthVerifyIfGiven, TLSClientAuthRequireAndVerify} {
		err := (&Config{TLS: &TLSConfig{
			CertFile:   tree.ServerCertFile,
			KeyFile:    tree.ServerKeyFile,
			ClientAuth: mode,
		}}).Validate()
		if err == nil || !strings.Contains(err.Error(), "no client certificate authority") {
			t.Errorf("%q with no client CA accepted: it would reject every certificate, got %v", mode, err)
		}
	}

	for _, mode := range []TLSClientAuth{TLSClientAuthNone, TLSClientAuthRequest} {
		err := (&Config{TLS: &TLSConfig{
			CertFile:      tree.ServerCertFile,
			KeyFile:       tree.ServerKeyFile,
			ClientAuth:    mode,
			ClientCAFiles: []string{tree.CAFile},
		}}).Validate()
		if err == nil || !strings.Contains(err.Error(), "never verifies") {
			t.Errorf("%q with client CAs configured: want a complaint that they are dead configuration, got %v", mode, err)
		}
	}

	if err := (&Config{TLS: &TLSConfig{CertFile: tree.ServerCertFile}}).Validate(); err == nil {
		t.Error("a certificate with no key must be refused")
	}
	if err := (&Config{TLS: &TLSConfig{}}).Validate(); err == nil {
		t.Error("an empty TLS configuration must be refused")
	}
}

func TestTLSEnvFillsGapsAndOptionsWin(t *testing.T) {
	c, err := newConfig(mapEnv{
		"WEBAPP_TLS_CERT":        "/env/cert.pem",
		"WEBAPP_TLS_KEY":         "/env/key.pem",
		"WEBAPP_TLS_CLIENT_CA":   "/env/ca-1.pem, /env/ca-2.pem",
		"WEBAPP_TLS_CLIENT_AUTH": "require-and-verify",
	}.lookup)
	if err != nil {
		t.Fatal(err)
	}
	if c.TLS == nil {
		t.Fatal("the environment configured nothing")
	}
	if c.TLS.CertFile != "/env/cert.pem" || c.TLS.KeyFile != "/env/key.pem" {
		t.Errorf("keypair from the environment: %+v", c.TLS)
	}
	if got := strings.Join(c.TLS.ClientCAFiles, ","); got != "/env/ca-1.pem,/env/ca-2.pem" {
		t.Errorf("client CAs = %q", got)
	}
	if c.TLS.ClientAuth != TLSClientAuthRequireAndVerify {
		t.Errorf("client auth = %q", c.TLS.ClientAuth)
	}

	// The common mixed configuration: paths baked into the image by an
	// option, mode chosen by the operator in the environment.
	c, err = newConfig(mapEnv{"WEBAPP_TLS_CLIENT_AUTH": "verify-if-given"}.lookup,
		WithTLS("/opt/cert.pem", "/opt/key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if c.TLS.CertFile != "/opt/cert.pem" || c.TLS.KeyFile != "/opt/key.pem" {
		t.Errorf("the option-set keypair was overwritten: %+v", c.TLS)
	}
	if c.TLS.ClientAuth != TLSClientAuthVerifyIfGiven {
		t.Errorf("the environment could not fill the mode: %q", c.TLS.ClientAuth)
	}

	// And the reverse: an option that states a mode is not overwritten by the
	// environment, because editing one variable must not be able to lower a
	// requirement the application raised on purpose.
	c, err = newConfig(mapEnv{"WEBAPP_TLS_CLIENT_AUTH": "none"}.lookup,
		WithTLS("/opt/cert.pem", "/opt/key.pem"),
		WithTLSClientAuth(TLSClientAuthRequireAndVerify),
		WithTLSClientCAs("/opt/ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if c.TLS.ClientAuth != TLSClientAuthRequireAndVerify {
		t.Errorf("the environment overrode an explicit option: %q", c.TLS.ClientAuth)
	}
}

func TestTLSEnvRejectsUnknownMode(t *testing.T) {
	_, err := newConfig(mapEnv{
		"WEBAPP_TLS_CERT":        "/env/cert.pem",
		"WEBAPP_TLS_KEY":         "/env/key.pem",
		"WEBAPP_TLS_CLIENT_AUTH": "verify_if_given",
	}.lookup)
	if err == nil || !strings.Contains(err.Error(), "WEBAPP_TLS_CLIENT_AUTH") {
		t.Fatalf("an unknown mode must name the variable: %v", err)
	}

	// An invalid value is reported even when an option already settled the
	// field. The operator who typed the variable expects it to mean
	// something, and silence is how a deployment ends up with two settings
	// for one knob and no way to tell which one is dead.
	dir := t.TempDir()
	_, err = newConfig(mapEnv{"WEBAPP_TLS_CLIENT_AUTH": "require_and_verify"}.lookup,
		WithTLS(filepath.Join(dir, "a.pem"), filepath.Join(dir, "b.pem")),
		WithTLSClientAuth(TLSClientAuthRequireAndVerify))
	if err == nil {
		t.Fatal("an invalid mode in the environment must be reported even when an option set the mode")
	}
}

// TestTLSEmptyVariablesAreIgnored keeps an orchestrator that exports empty
// variables from producing a half-configured TLS listener.
func TestTLSEmptyVariablesAreIgnored(t *testing.T) {
	c, err := newConfig(mapEnv{
		"WEBAPP_TLS_CERT":        "",
		"WEBAPP_TLS_KEY":         "  ",
		"WEBAPP_TLS_CLIENT_CA":   ",,",
		"WEBAPP_TLS_CLIENT_AUTH": "",
	}.lookup)
	if err != nil {
		t.Fatalf("empty variables are absent variables: %v", err)
	}
	if c.TLS != nil {
		t.Errorf("empty TLS variables allocated a configuration: %+v", c.TLS)
	}
}

// TestNewFailsOnUnusableTLS is the promise the transport change rests on: a
// certificate problem is a construction failure, so a deployment that cannot
// serve TLS never starts.
func TestNewFailsOnUnusableTLS(t *testing.T) {
	dir := t.TempDir()
	_, err := New(baseTestOptions(t, WithTLS(filepath.Join(dir, "absent.pem"), filepath.Join(dir, "absent-key.pem")))...)
	if err == nil {
		t.Fatal("New accepted a keypair that does not exist")
	}
	if !strings.Contains(err.Error(), "keypair") {
		t.Errorf("error should name the certificate problem: %v", err)
	}
}

// TestNewServerCarriesTLSConfig keeps the resolved configuration attached to the
// server an application inspects, which is what lets a test or an operator see
// the effective policy without starting a listener.
func TestNewServerCarriesTLSConfig(t *testing.T) {
	if srv := newTestApp(t).newServer(); srv.TLSConfig != nil {
		t.Error("a plain application's server should have no TLS configuration")
	}

	tree := tlsfixtures.New(t)
	a := newTestApp(t,
		WithTLS(tree.ServerCertFile, tree.ServerKeyFile),
		WithTLSClientCAs(tree.CAFile),
		WithTLSClientAuth(TLSClientAuthRequireAndVerify),
	)
	srv := a.newServer()
	if srv.TLSConfig == nil {
		t.Fatal("a TLS-configured application's server has no TLS configuration")
	}
	if srv.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Errorf("server ClientAuth = %v", srv.TLSConfig.ClientAuth)
	}
	if srv.TLSConfig.ClientCAs == nil {
		t.Error("the server has no trusted client authorities")
	}
	if got := a.clientAuthMode(); got != string(TLSClientAuthRequireAndVerify) {
		t.Errorf("clientAuthMode() = %q", got)
	}
}

// TestServeListenerHandshakes drives real handshakes through the listener the
// framework starts, because everything the certificate work depends on is
// decided by crypto/tls: whether a chain verified, whether a browser can still
// reach a server that also serves machines, and whether a client presenting an
// untrusted certificate is refused before it reaches a handler.
func TestServeListenerHandshakes(t *testing.T) {
	tree := tlsfixtures.New(t)
	rogue := tlsfixtures.New(t)

	var handlerReached atomic.Bool

	a := newTestApp(t,
		WithTLS(tree.ServerCertFile, tree.ServerKeyFile),
		WithTLSClientCAs(tree.CAFile),
		WithTLSClientAuth(TLSClientAuthVerifyIfGiven),
	)
	a.Route("/", func(r Router) {
		r.Get("/whoami", func(w http.ResponseWriter, req *http.Request) {
			handlerReached.Store(true)
			if req.TLS == nil {
				t.Error("a TLS request reached the handler with no TLS state")
			}
			if len(req.TLS.VerifiedChains) > 0 {
				io.WriteString(w, "verified:"+req.TLS.VerifiedChains[0][0].Subject.CommonName)
				return
			}
			// A client that presented an unverified certificate would land
			// here too, which is the distinction every later check relies on.
			if len(req.TLS.PeerCertificates) > 0 {
				io.WriteString(w, "unverified:"+req.TLS.PeerCertificates[0].Subject.CommonName)
				return
			}
			io.WriteString(w, "anonymous")
		})
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- a.ServeListener(ln) }()
	t.Cleanup(func() {
		if err := a.Shutdown(context.Background()); err != nil {
			t.Errorf("Shutdown: %v", err)
		}
		if err := <-serveErr; err != nil {
			t.Errorf("ServeListener: %v", err)
		}
	})

	url := "https://" + ln.Addr().String() + "/whoami"

	// A browser: no certificate at all, and served.
	if body := httpsGet(t, url, tlsfixtures.NoCertTLSConfig(t, tree)); body != "anonymous" {
		t.Errorf("client without a certificate got %q, want anonymous", body)
	}

	// A machine whose certificate chains to the configured authority.
	if body := httpsGet(t, url, tree.TLSConfig(t, "agent.example.com")); body != "verified:agent.example.com" {
		t.Errorf("trusted client got %q", body)
	}

	// A machine holding a certificate from an authority nobody trusts. The
	// handshake must fail: reaching a handler with an unverified certificate
	// is how certificate authentication becomes a formality.
	rogueClient := rogue.TLSConfig(t, "agent.example.com")
	rogueClient.RootCAs = x509Roots(t, tree)
	if body, failed := tryHTTPSGet(url, rogueClient); !failed {
		t.Fatalf("an untrusted certificate was accepted, and answered %q", body)
	}

	// Plain HTTP to a TLS listener must never reach a handler. net/http
	// answers it with its own 400, which is the right outcome and worth
	// pinning: an application that believed it was serving TLS while
	// something answered in the clear on the same port would not otherwise
	// notice.
	handlerReached.Store(false)
	if body, refused := plainGet("http://" + ln.Addr().String() + "/whoami"); !refused || handlerReached.Load() {
		t.Errorf("plain HTTP was served by a TLS-configured application: %q", body)
	}
}

// x509Roots reads the given trees' authorities into a client root pool.
func x509Roots(t *testing.T, trees ...*tlsfixtures.Tree) *x509.CertPool {
	t.Helper()

	pool := x509.NewCertPool()
	for _, tr := range trees {
		pemBytes, err := os.ReadFile(tr.CAFile)
		if err != nil {
			t.Fatal(err)
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			t.Fatalf("%s holds no certificate", tr.CAFile)
		}
	}
	return pool
}

// httpsGet performs one GET over TLS, retrying only while the listener is not
// yet accepting connections, so the test needs no sleep.
func httpsGet(t *testing.T, url string, tlsConfig *tls.Config) string {
	t.Helper()

	body, failed := tryHTTPSGet(url, tlsConfig)
	if failed {
		t.Fatalf("GET %s failed", url)
	}
	return body
}

// tryHTTPSGet reports the body and whether the request failed at all, which is
// what a test asserting a refused handshake needs.
func tryHTTPSGet(url string, tlsConfig *tls.Config) (body string, failed bool) {
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsConfig},
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := client.Get(url)
		if err != nil {
			if time.Now().Before(deadline) && (strings.Contains(err.Error(), "connection refused") ||
				strings.Contains(err.Error(), "connection reset")) {
				time.Sleep(20 * time.Millisecond)
				continue
			}
			return err.Error(), true
		}
		data, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			return readErr.Error(), true
		}
		if resp.StatusCode != http.StatusOK {
			return string(data), true
		}
		return string(data), false
	}
}

// plainGet performs one cleartext GET and reports the body and whether the
// server refused to serve it.
func plainGet(url string) (string, bool) {
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return err.Error(), true
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return string(data), resp.StatusCode != http.StatusOK
}
