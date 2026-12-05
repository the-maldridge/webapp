package webapp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/the-maldridge/authware"
	"github.com/the-maldridge/webapp/auth"
	"github.com/the-maldridge/webapp/internal/tlsfixtures"
)

// hostCertMechanism is the smallest thing that satisfies CertMechanism: it turns
// a verified chain's subject into a principal. The behaviour under test here is
// the core's refusal to start a route table that demands a certificate nothing
// can supply, so the mechanism itself stays boring.
type hostCertMechanism struct{}

func (hostCertMechanism) Name() string { return "test-hosts" }

func (hostCertMechanism) AuthCert(r *http.Request) (authware.User, error) {
	chains := auth.VerifiedChains(r)
	if len(chains) == 0 || len(chains[0]) == 0 {
		return authware.User{}, authware.ErrUnauthenticated{}
	}
	return authware.User{Identity: chains[0][0].Subject.CommonName}, nil
}

// requireCertApp builds an application with one route behind RequireCert, which
// is the configuration checkConfiguration exists to inspect.
func requireCertApp(t *testing.T, opts ...Option) *App {
	t.Helper()

	a := newTestApp(t, opts...)
	a.Route("/api/escrow", func(r Router) {
		r.Post("/update-token", r.RequireCert(okHandler))
	})
	return a
}

func TestRequireCertRefusesToStartUnderconfigured(t *testing.T) {
	fixture := tlsfixtures.New(t)

	cases := []struct {
		name     string
		opts     []Option
		service  bool
		certMech bool
		want     string
	}{
		{
			name: "no service",
			// A guarded route on an application that never installed
			// authentication is a 500 forever; refusing to start says so
			// at the moment an operator can still fix it.
			opts: []Option{
				WithTLS(fixture.ServerCertFile, fixture.ServerKeyFile),
				WithTLSClientCAs(fixture.CAFile),
				WithTLSClientAuth(TLSClientAuthRequireAndVerify),
			},
			want: "no authentication service is installed",
		},
		{
			name:    "no certificate mechanism",
			opts:    nil,
			service: true,
			want:    "no certificate mechanism is installed",
		},
		{
			name:     "plain HTTP",
			opts:     nil,
			service:  true,
			certMech: true,
			want:     "serves plain HTTP",
		},
		{
			// Requesting a certificate without verifying it is legal as
			// transport (a proxy in front may do the checking) and useless
			// as an identity: nothing is ever verified, so no mechanism is
			// ever consulted.
			name: "client certificates requested but not verified",
			opts: []Option{
				WithTLS(fixture.ServerCertFile, fixture.ServerKeyFile),
				WithTLSClientAuth(TLSClientAuthRequest),
			},
			service:  true,
			certMech: true,
			want:     `client auth is "request"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := requireCertApp(t, tc.opts...)
			if tc.service {
				svc := newCoreAuthService(t)
				if tc.certMech {
					svc = newCoreAuthService(t, auth.WithCertMechanism(hostCertMechanism{}))
				}
				installAuth(t, a, svc)
			}

			ln := loopbackListener(t)
			err := a.ServeListener(ln)
			if err == nil {
				t.Fatal("ServeListener accepted a configuration that can never authenticate a certificate")
			}
			if !strings.Contains(err.Error(), "RequireCert") {
				t.Errorf("error = %v, want it to name the guard at fault", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestRequireCertStartsWithVerifyingListener(t *testing.T) {
	fixture := tlsfixtures.New(t)

	a := requireCertApp(t,
		WithTLS(fixture.ServerCertFile, fixture.ServerKeyFile),
		WithTLSClientCAs(fixture.CAFile),
		WithTLSClientAuth(TLSClientAuthVerifyIfGiven),
	)
	installAuth(t, a, newCoreAuthService(t, auth.WithCertMechanism(hostCertMechanism{})))

	ln := loopbackListener(t)
	served := make(chan error, 1)
	go func() { served <- a.ServeListener(ln) }()
	t.Cleanup(func() {
		if err := a.Shutdown(context.Background()); err != nil {
			t.Errorf("Shutdown: %v", err)
		}
		if err := <-served; err != nil {
			t.Errorf("ServeListener: %v", err)
		}
	})

	// A caller that presents nothing reaches the guard and is refused, which
	// is the sound end of the configuration: the server is listening, the
	// route is reachable, and the certificate is what is missing.
	status := httpsPostStatus(t, "https://"+ln.Addr().String()+"/api/escrow/update-token",
		tlsfixtures.NoCertTLSConfig(t, fixture))
	if status != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", status)
	}
}

func TestRequireCertRouteRejectsCertificatelessRequest(t *testing.T) {
	a := newTestApp(t)
	installAuth(t, a, newCoreAuthService(t, auth.WithCertMechanism(hostCertMechanism{})))

	a.Route("/api/escrow", func(r Router) {
		r.Post("/update-token", r.RequireCert(okHandler))
	})

	// Driven through the handler rather than a handshake: the in-process
	// request has no TLS state at all, which is the same as a connection
	// that presented nothing, and the guard's answer must be a refusal.
	rec := a.send(t, httptest.NewRequest(http.MethodPost, "/api/escrow/update-token", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "ok") {
		t.Error("the guarded handler ran")
	}
}

func TestRequireCertWithoutServiceIsAConfigurationError(t *testing.T) {
	a := newTestApp(t)
	a.Route("/api/escrow", func(r Router) {
		r.Post("/update-token", r.RequireCert(okHandler))
	})

	rec := a.send(t, httptest.NewRequest(http.MethodPost, "/api/escrow/update-token", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500: a guarded route with no service is a broken application, not an anonymous caller", rec.Code)
	}
}

func TestVerifiedChainsEmptyForPlainRequest(t *testing.T) {
	// The guard's decision comes from the handshake, so a request with no TLS
	// state must read as no chains rather than panicking or reading a stale
	// field.
	if chains := auth.VerifiedChains(httptest.NewRequest(http.MethodGet, "/", nil)); len(chains) != 0 {
		t.Errorf("chains = %v, want none", chains)
	}
	var _ *x509.Certificate
}

// loopbackListener binds port 0 and cleans up, for the tests that must prove a
// server starts or refuses to start rather than drive a handler in process.
func loopbackListener(t *testing.T) net.Listener {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// httpsPostStatus posts an empty body to an HTTPS URL and reports the status
// code, retrying the handful of milliseconds it can take a server started in a
// goroutine to begin accepting connections.
func httpsPostStatus(t *testing.T, url string, tlsConfig *tls.Config) int {
	t.Helper()

	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsConfig},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := client.Post(url, "application/json", strings.NewReader("{}"))
		if err == nil {
			defer resp.Body.Close()
			return resp.StatusCode
		}
		if !strings.Contains(err.Error(), "connection refused") &&
			!strings.Contains(err.Error(), "connection reset") {
			t.Fatalf("GET %s: %v", url, err)
		}
		if time.Now().After(deadline) {
			t.Fatalf("GET %s: %v", url, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
