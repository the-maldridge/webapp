package auth

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// CertMechanism turns a request whose client certificate the handshake verified
// into an identity.
//
// It is a third credential kind rather than an alias for one of authware's two
// interfaces, and that is deliberate. authware's Authenticator is
// "identity plus password", and its TokenAuthenticator is "opaque string";
// neither takes the request, so neither can be handed a connection whose peer
// proved its identity by presenting a certificate chain. Declaring a
// look-alike of one of them and quietly passing the certificate in as the
// password string would have made potd's agent work, and would have made every
// log line, audit trail, and revocation story for a host principal a lie about
// what credential was used. The rule this package follows, take authware's
// shape when it fits, has an edge here, and the edge is this interface.
//
// AuthCert receives the whole request rather than a parsed chain because the
// information a mechanism needs varies by deployment: one reads the subject's
// common name, another matches the extended key usage, a third wants the whole
// VerifiedChains to check against an authority that is not the one the listener
// was configured with. Handing over the request keeps all of those possible
// without this package having to predict them.
//
// A mechanism is consulted only for a request whose certificate the handshake
// already verified, so it never has to decide whether to trust the chain. It
// decides what a trusted chain means.
type CertMechanism interface {
	// AuthCert returns the identity a verified client certificate names.
	//
	// A mechanism that does not recognise the certificate returns an error
	// rather than a zero User and nil, the same convention the password chain
	// uses, so that "not mine" and "I refuse this one" stay distinguishable in
	// the log and the chain can move on.
	AuthCert(r *http.Request) (User, error)

	// Name names the mechanism, for logs and for User.AuthedBy.
	Name() string
}

// VerifiedChains returns the certificate chains the TLS handshake verified for
// this request, and nil when there are none.
//
// It exists because the field it reads is easy to get wrong. r.TLS.PeerCertificates
// holds whatever the client sent, verified or not, and r.TLS.VerifiedChains is
// populated only when the handshake actually verified it, which in the
// request-client-certificate mode never happens at all. A mechanism that reads
// the first peer certificate is reading a document the client wrote.
func VerifiedChains(r *http.Request) [][]*x509.Certificate {
	if r == nil || r.TLS == nil {
		return nil
	}
	return r.TLS.VerifiedChains
}

// WithCertMechanism appends a certificate mechanism.
//
// There is no database-backed certificate mechanism to install by default,
// unlike the password and token chains: a certificate is its own authority, and
// a table of rows saying which subject names which principal is a second
// certificate store, kept in sync with the first by someone, which is the same
// arrangement as two password files and fails the same way.
//
// The listener has to be configured to verify client certificates for any of
// this to fire; see webapp.WithTLSClientCAs and webapp.WithTLSClientAuth. A
// mechanism installed while the server asks for certificates without verifying
// them is installed but never called, because nothing is ever verified.
func WithCertMechanism(m CertMechanism) Option {
	return func(s *Service) error {
		if m == nil {
			return errors.New("auth: WithCertMechanism called with nil")
		}
		s.certMechanisms = append(s.certMechanisms, m)
		return nil
	}
}

// CertMechanisms returns the installed certificate mechanisms, for an
// application that wants to display or assert on the configuration. It is a
// third list rather than entries in the other two because the chains answer
// different questions, and an admin screen that showed passwords and hosts in
// one column would be a screen that lies about what can authenticate.
func (s *Service) CertMechanisms() []string {
	names := make([]string, 0, len(s.certMechanisms))
	for _, m := range s.certMechanisms {
		names = append(names, m.Name())
	}
	return names
}

// HasCertMechanisms reports whether any certificate mechanism is installed.
// The web core uses it to refuse to start an application that guards a route by
// certificate with nothing to check the certificate against.
func (s *Service) HasCertMechanisms() bool { return len(s.certMechanisms) > 0 }

// WithCertCSRFExemption stops the CSRF check from applying to requests that
// authenticated by client certificate.
//
// It is off by default, and the default is the safe side of a real trade-off.
// A verified client certificate cannot be presented by a cross-site form, so
// the CSRF check has nothing to add on such a request, and an application whose
// agents post JSON would fail every one of them if a token were demanded. But
// "it cannot be forged" is an argument about the transport, and the transport is
// decided by the deployment rather than by this package: one listener that also
// serves browsers, or a proxy that injects a client certificate from somewhere
// else, moves that argument out of reach. The exemption is therefore something
// an application asks for by name.
//
// Most applications do not need it. A machine client that keeps no cookies does
// not trigger the check anyway: the check applies to a session or to a request
// that carried the CSRF cookie, and an agent has neither.
func WithCertCSRFExemption() Option {
	return func(s *Service) error {
		s.certCSRFExempt = true
		return nil
	}
}

// CertCSRFExempt reports whether the certificate CSRF exemption is in effect.
func (s *Service) CertCSRFExempt() bool { return s.certCSRFExempt }

// RequireCert returns middleware that refuses a request unless this very
// request arrived over a TLS connection whose client certificate verified.
//
// It is deliberately stricter than "this request is authenticated". A session
// minted from a certificate (which is how a human with a personal certificate
// gets a cookie, see Issue) carries that identity, and a guard that accepted
// it would let a host certificate that once touched a browser authenticate
// forever afterward from a cookie in someone else's jar, from a machine that
// never held the key. Requiring the credential on the request that needs it is
// what keeps a machine principal a machine principal.
//
// It says nothing about permissions. Compose it with Require when a certificate
// has to mean a particular grant as well as a particular host:
//
//	r.MethodErr("POST", "/api/escrow/update-token",
//		r.RequireCert(svc.Require(auth.P("potd", "agent"))(handler)))
//
// A route guarded this way on a service with no certificate mechanism installed
// refuses everything, which is the correct direction for a misconfiguration to
// fail in. The web core turns that state into a startup failure rather than
// leaving it to be discovered as a client that cannot get in.
func (s *Service) RequireCert() func(http.Handler) http.Handler {
	if !s.HasCertMechanisms() {
		s.logger.Error("auth: RequireCert installed with no certificate mechanism; the route will refuse every request",
			"hint", "install one with auth.WithCertMechanism, or configure the listener to verify client certificates")
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			info := s.Info(r)
			if info.Via != ViaCert || info.User.Identity == "" {
				s.deny(w, r, Denial{Kind: DenialNoUser})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// fromCert resolves an identity from a client certificate the handshake
// verified, consulting each certificate mechanism in turn.
//
// The verification gate is this function's, not the mechanisms': it refuses
// unless VerifiedChains is populated, so a mechanism cannot be reached by a
// connection that presented a certificate nobody vouched for, and no mechanism
// has to remember to check. That is also why a listener in request-client-cert
// mode reaches no mechanism at all: nothing is verified there, and "the client
// told us who it is" is not authentication.
func (s *Service) fromCert(r *http.Request) (User, time.Time, bool, error) {
	if len(s.certMechanisms) == 0 {
		return User{}, time.Time{}, false, nil
	}
	chains := VerifiedChains(r)
	if len(chains) == 0 || len(chains[0]) == 0 {
		return User{}, time.Time{}, false, nil
	}

	var errs []error
	for _, m := range s.certMechanisms {
		resolved, err := m.AuthCert(r)
		switch {
		case err == nil:
			// Normalized like every other identity: the local principal is one
			// namespace, and permission checks and ownership rows key off it.
			identity := normalizeIdentity(resolved.Identity)
			if identity == "" {
				continue
			}
			groups := resolved.Groups
			if groups == nil {
				groups = map[string]struct{}{}
			}
			return User{Identity: identity, Groups: groups, AuthedBy: m.Name()},
				chains[0][0].NotAfter, true, nil

		case expectedRejection(err):
			errs = append(errs, fmt.Errorf("%s: %w", m.Name(), err))
		default:
			errs = append(errs, fmt.Errorf("%s: %w", m.Name(), err))
			s.logger.WarnContext(r.Context(), "auth: certificate mechanism failed",
				"mechanism", m.Name(), "error", err)
		}
	}

	if len(errs) > 0 {
		return User{}, time.Time{}, false, errors.Join(errs...)
	}
	return User{}, time.Time{}, false, nil
}
