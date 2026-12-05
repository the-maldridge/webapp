package webapp

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
)

// TLSClientAuth says what the server does with a certificate the client
// presents. The four values are the four positions a server can take
// between "I do not care who you are" and "you are who your certificate
// says you are", and the gap between them is where most mTLS mistakes
// happen: a deployment that means the last one and gets the second still
// completes handshakes, still looks healthy, and authenticates nobody.
//
// The names are spelled as words rather than exported as crypto/tls's
// constants so that they can come from an environment variable, which is
// how a deployment that terminates TLS for browsers and requires
// certificates from agents expresses the difference.
type TLSClientAuth string

const (
	// TLSClientAuthNone never asks for a client certificate. It is the
	// behaviour a server has always had, and it is the default.
	TLSClientAuthNone TLSClientAuth = "none"

	// TLSClientAuthRequest asks the client for a certificate and accepts
	// the connection without one. Verified chains are not produced, so a
	// certificate seen in this mode is information, not proof: it is
	// whatever the client chose to send.
	TLSClientAuthRequest TLSClientAuth = "request"

	// TLSClientAuthVerifyIfGiven accepts a connection with no certificate
	// at all, and verifies one that does arrive against the configured
	// certificate authorities. This is the mode a single listener needs
	// when it serves browser users on some routes and certificate-holding
	// machines on others: the browser is not turned away at the handshake,
	// and the machine route can insist on a verified certificate in
	// middleware, where the distinction is meaningful.
	TLSClientAuthVerifyIfGiven TLSClientAuth = "verify-if-given"

	// TLSClientAuthRequireAndVerify refuses the handshake unless the
	// client presents a certificate that chains to a configured
	// authority. Nothing reaches the router without one, which makes it
	// the only mode safe for a listener dedicated to certificate
	// authentication.
	TLSClientAuthRequireAndVerify TLSClientAuth = "require-and-verify"
)

// parseTLSClientAuth reads a client-auth mode from configuration. The
// comparison is case-insensitive, and anything that is not one of the
// four words is an error naming the valid values, for the same reason the
// debug flag rejects "ture": a mode that quietly fell back to "none"
// would turn a certificate requirement off without saying so.
func parseTLSClientAuth(raw string) (TLSClientAuth, error) {
	mode := TLSClientAuth(strings.ToLower(strings.TrimSpace(raw)))
	switch mode {
	case TLSClientAuthNone, TLSClientAuthRequest, TLSClientAuthVerifyIfGiven, TLSClientAuthRequireAndVerify:
		return mode, nil
	default:
		return "", fmt.Errorf("%q is not a client-auth mode (want none, request, verify-if-given, or require-and-verify)", raw)
	}
}

// needsClientCAs reports whether a mode verifies certificates, and
// therefore cannot mean anything without at least one authority to verify
// against.
func (m TLSClientAuth) needsClientCAs() bool {
	return m == TLSClientAuthVerifyIfGiven || m == TLSClientAuthRequireAndVerify
}

// TLSConfig describes how this application terminates TLS. A *Config
// holds one by pointer, and a nil pointer means plain HTTP, exactly as it
// did before TLS was configurable: an application that never mentions any
// of these settings cannot accidentally start speaking TLS, and one that
// wants TLS states it, which is the only way a deployment can tell the
// difference between "plain HTTP is intended" and "nobody thought about
// it".
type TLSConfig struct {
	// CertFile and KeyFile name the PEM-encoded server certificate and
	// its private key. Both are required once TLS is configured: a
	// certificate without a key cannot be served, and a key without a
	// certificate is a file whose purpose nobody can tell.
	CertFile string
	KeyFile  string

	// ClientCAFiles names the PEM bundles of certificate authorities whose
	// client certificates this server trusts. More than one exists for
	// the same reason a fleet has more than one CA: a new authority is
	// published before the old one is retired, and both have to verify
	// during the overlap.
	ClientCAFiles []string

	// ClientAuth says what to do with a client certificate. Empty is
	// treated as TLSClientAuthNone.
	ClientAuth TLSClientAuth
}

// serverTLSConfig builds the crypto/tls configuration the http.Server
// runs with, loading the keypair and the client authorities from disk so
// that a missing file, a mismatched key, and a bundle containing no
// certificates are all startup failures.
//
// Doing this at construction rather than at the first handshake is the
// whole point. An unreadable certificate discovered when the first
// request arrives looks like a client problem, and an unreadable client
// CA looks like nothing at all: the handshake simply fails for everyone
// who presented a certificate, which is indistinguishable from a client
// that was misconfigured. potd shipped for months with exactly that
// second failure mode, where a missing CA file was logged and the server
// continued with no client verification configured.
func (c *Config) serverTLSConfig() (*tls.Config, error) {
	t := c.TLS
	if t == nil {
		return nil, errors.New("tls: no configuration to build")
	}

	if t.CertFile == "" || t.KeyFile == "" {
		return nil, fmt.Errorf("tls: a certificate and a key are both required (cert %q, key %q)", t.CertFile, t.KeyFile)
	}

	cert, err := tls.LoadX509KeyPair(t.CertFile, t.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("tls: could not load the keypair %s and %s: %w", t.CertFile, t.KeyFile, err)
	}

	mode := t.ClientAuth
	if mode == "" {
		mode = TLSClientAuthNone
	}
	if _, err := parseTLSClientAuth(string(mode)); err != nil {
		return nil, fmt.Errorf("tls: %w", err)
	}

	if mode.needsClientCAs() && len(t.ClientCAFiles) == 0 {
		return nil, fmt.Errorf("tls: client auth %q verifies certificates but no client certificate authority is configured, which would reject every certificate", mode)
	}
	if len(t.ClientCAFiles) > 0 && !mode.needsClientCAs() {
		return nil, fmt.Errorf("tls: %d client certificate authorit%s configured but client auth is %q, which never verifies a certificate; use verify-if-given or require-and-verify",
			len(t.ClientCAFiles), plural(len(t.ClientCAFiles), "y", "ies"), mode)
	}

	out := &tls.Config{
		Certificates: []tls.Certificate{cert},
		// TLS 1.0 and 1.1 are broken in ways that are not debatable, and
		// a server that offers them is reporting on its clients rather
		// than protecting them. An application that needs an older
		// minimum has a reason it can put in a comment; the default has
		// no business carrying the risk for everyone else.
		MinVersion: tls.VersionTLS12,
	}

	switch mode {
	case TLSClientAuthNone:
		out.ClientAuth = tls.NoClientCert
	case TLSClientAuthRequest:
		out.ClientAuth = tls.RequestClientCert
	case TLSClientAuthVerifyIfGiven:
		out.ClientAuth = tls.VerifyClientCertIfGiven
	case TLSClientAuthRequireAndVerify:
		out.ClientAuth = tls.RequireAndVerifyClientCert
	}

	if len(t.ClientCAFiles) > 0 {
		pool := x509.NewCertPool()
		for _, path := range t.ClientCAFiles {
			pemBytes, err := os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("tls: could not read client certificate authority %s: %w", path, err)
			}
			// AppendCertsFromPEM reports whether it found anything. A
			// bundle that parses as text but holds no certificate would
			// otherwise produce an empty pool, and an empty pool rejects
			// every client, which is a silent way to look secure.
			if !pool.AppendCertsFromPEM(pemBytes) {
				return nil, fmt.Errorf("tls: client certificate authority %s contains no certificate", path)
			}
		}
		out.ClientCAs = pool
	}

	return out, nil
}

// plural picks the English form of a count for use in an error message.
func plural(n int, singular, many string) string {
	if n == 1 {
		return singular
	}
	return many
}
