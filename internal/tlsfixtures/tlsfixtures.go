// Package tlsfixtures generates the certificates a mutual-TLS test needs.
//
// It exists because the only honest way to test certificate authentication is to
// perform a handshake. A test that builds an *http.Request with a fabricated TLS
// field asserts that the code parses a structure it made up: it passes whatever
// the implementation does, including trusting a certificate chain that never
// verified, which is the specific defect the code is written to prevent. The
// same reason the framework's testas package cannot satisfy a guard applies
// here, and the same fix works: get a real client through a real listener.
//
// The certificates are generated rather than committed. A committed test key is
// a key somebody will copy into a deployment, and the presence of a private key
// in a repository is a finding in every scan of it, so a fixture that has to be
// committed would be a fixture that has to be replaced the first time anyone
// looked seriously at the project. Generation costs a few milliseconds of
// ECDSA key creation per test, and a test that has to wait for it is a test that
// is not going to be skipped.
package tlsfixtures

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Tree is one certificate authority together with a server certificate it
// issued, and the client certificates an application under test can present.
//
// The authority is exposed as a file because that is what the server
// configuration takes. A second, unrelated Tree is how a test produces a
// certificate the server must reject: there is no need to model revocation to
// test that an unknown issuer is refused, and it is the more common case.
type Tree struct {
	// CAFile is the PEM bundle to hand to a server as a trusted client
	// certificate authority, or to a client as the root it uses to verify
	// the server.
	CAFile string

	// ServerCertFile and ServerKeyFile are the keypair for a server whose
	// certificate is valid for localhost and 127.0.0.1.
	ServerCertFile string
	ServerKeyFile  string

	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
}

// Client is a client certificate issued by a Tree, ready to present.
type Client struct {
	// CommonName is the subject the certificate carries, which is the
	// identity an application's certificate mechanism reads.
	CommonName string

	// CertFile and KeyFile are the keypair to present.
	CertFile string
	KeyFile  string
}

// New generates a fresh authority and a server certificate for localhost.
//
// Everything is written into t.TempDir(), so the material is gone when the test
// finishes and two tests never share a key.
func New(tb testing.TB) *Tree {
	tb.Helper()

	caCert, caKey := newAuthority(tb)
	dir := tb.TempDir()

	tree := &Tree{
		caCert: caCert,
		caKey:  caKey,
		CAFile: filepath.Join(dir, "ca.pem"),
	}
	writeFile(tb, tree.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw}))

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatalf("tlsfixtures: generate server key: %v", err)
	}
	serverCert := newLeafWithKey(tb, caCert, caKey, "localhost", x509.ExtKeyUsageServerAuth,
		[]string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, &serverKey.PublicKey)
	tree.ServerCertFile = filepath.Join(dir, "server-cert.pem")
	tree.ServerKeyFile = filepath.Join(dir, "server-key.pem")
	writeFile(tb, tree.ServerCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverCert.Raw}))
	writeFile(tb, tree.ServerKeyFile, marshalKey(tb, serverKey))

	return tree
}

// NewClient issues a client certificate with the given common name.
//
// The name is an argument rather than a fixed value because the thing under test
// is usually what an application makes of a subject: which label of a hostname
// it uses, how it compares case, what it does with an empty one.
func (tr *Tree) NewClient(tb testing.TB, commonName string) *Client {
	tb.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatalf("tlsfixtures: generate client key: %v", err)
	}
	cert := newLeafWithKey(tb, tr.caCert, tr.caKey, commonName, x509.ExtKeyUsageClientAuth, nil, nil, &key.PublicKey)

	dir := filepath.Dir(tr.CAFile)
	client := &Client{
		CommonName: commonName,
		CertFile:   filepath.Join(dir, "client-"+sanitize(commonName)+"-cert.pem"),
		KeyFile:    filepath.Join(dir, "client-"+sanitize(commonName)+"-key.pem"),
	}
	writeFile(tb, client.CertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	writeFile(tb, client.KeyFile, marshalKey(tb, key))
	return client
}

// TLSConfig returns a client configuration that presents the named certificate
// and trusts this tree's authority for the server.
func (tr *Tree) TLSConfig(tb testing.TB, commonName string) *tls.Config {
	tb.Helper()
	return tr.NewClient(tb, commonName).TLSConfig(tb, tr)
}

// TLSConfig returns a client configuration that presents this certificate and
// trusts the authority of the given trees for the server.
func (c *Client) TLSConfig(tb testing.TB, trees ...*Tree) *tls.Config {
	tb.Helper()

	cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		tb.Fatalf("tlsfixtures: load client keypair: %v", err)
	}
	pool := x509.NewCertPool()
	for _, tr := range trees {
		pemBytes, err := os.ReadFile(tr.CAFile)
		if err != nil {
			tb.Fatalf("tlsfixtures: read authority: %v", err)
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			tb.Fatalf("tlsfixtures: %s holds no certificate", tr.CAFile)
		}
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		MinVersion:   tls.VersionTLS12,
	}
}

// NoCertTLSConfig returns a client configuration that trusts the given trees and
// presents no certificate, which is the shape of a browser arriving at a server
// that also serves machines.
func NoCertTLSConfig(tb testing.TB, trees ...*Tree) *tls.Config {
	tb.Helper()

	pool := x509.NewCertPool()
	for _, tr := range trees {
		pemBytes, err := os.ReadFile(tr.CAFile)
		if err != nil {
			tb.Fatalf("tlsfixtures: read authority: %v", err)
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			tb.Fatalf("tlsfixtures: %s holds no certificate", tr.CAFile)
		}
	}
	return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
}

// newAuthority makes a self-signed CA, valid for a day, which is longer than any
// test runs and shorter than the window in which a stray fixture could be
// mistaken for something durable.
func newAuthority(tb testing.TB) (*x509.Certificate, *ecdsa.PrivateKey) {
	tb.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatalf("tlsfixtures: generate CA key: %v", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial(tb),
		Subject:               pkix.Name{CommonName: "webapp test authority", Organization: []string{"webapp tests"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	return sign(tb, tmpl, tmpl, &key.PublicKey, key), key
}

// newLeafWithKey issues a leaf bound to a public key the caller already holds,
// which is the only way a caller can write a certificate and a key that belong
// to each other.
func newLeafWithKey(tb testing.TB, ca *x509.Certificate, caKey *ecdsa.PrivateKey, commonName string, eku x509.ExtKeyUsage,
	dnsNames []string, ips []net.IP, pub *ecdsa.PublicKey) *x509.Certificate {
	tb.Helper()

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial(tb),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{eku},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	return sign(tb, tmpl, ca, pub, caKey)
}

// sign writes the certificate, failing the test rather than returning an error:
// a fixture that could not be built has no interesting second branch.
func sign(tb testing.TB, tmpl, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) *x509.Certificate {
	tb.Helper()

	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		tb.Fatalf("tlsfixtures: sign certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		tb.Fatalf("tlsfixtures: parse certificate: %v", err)
	}
	return cert
}

// marshalKey encodes a private key as a PKCS#8 PEM block.
func marshalKey(tb testing.TB, key *ecdsa.PrivateKey) []byte {
	tb.Helper()

	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		tb.Fatalf("tlsfixtures: marshal key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// serial draws a random certificate serial number, as a certificate authority
// would.
func serial(tb testing.TB) *big.Int {
	tb.Helper()

	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		tb.Fatalf("tlsfixtures: serial number: %v", err)
	}
	return n
}

// sanitize turns a common name into something safe to embed in a filename. A
// test naming a client "../../etc/passwd" is not attacking the fixture; it is
// naming a client after the hostname-shaped string its application parses, and
// the fixture has to survive that without writing outside its directory.
func sanitize(name string) string {
	if name == "" {
		return "anonymous"
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	return b.String()
}

// writeFile writes fixture material with the modes a key would have in a
// deployment, so that a test exercising a file-permission problem and a test
// exercising a missing file are not the same test by accident.
func writeFile(tb testing.TB, path string, data []byte) {
	tb.Helper()

	mode := os.FileMode(0o600)
	if err := os.WriteFile(path, data, mode); err != nil {
		tb.Fatalf("tlsfixtures: write %s: %v", path, err)
	}
}
