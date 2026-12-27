package oidc

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/client"
)

// providerTimeout bounds each request to the provider when the application
// supplies no HTTP client.
const providerTimeout = 10 * time.Second

// Config describes this application as a client of a provider.
type Config struct {
	// Issuer is the provider's issuer URL, exactly as it states it. It must
	// be https, or http on a loopback address.
	Issuer string

	// ClientID names this application at the provider.
	ClientID string

	// Key is the PEM private key the client assertion is signed with. Set
	// Key or KeyFile.
	Key     []byte
	KeyFile string

	// KeyID is the "kid" the provider has this key's public half under.
	KeyID string

	// ExternalURL is where browsers reach this application, with no path,
	// such as "https://tasks.example.org". The redirect URIs are built from
	// it and never from a request's Host header. Register
	// ExternalURL+CallbackPath as the redirect URI and ExternalURL+"/" as the
	// post-logout redirect URI, and ExternalURL+BackChannelLogoutPath as the
	// back-channel logout URI.
	ExternalURL string

	// Scopes to request. Empty means "openid profile". "openid" is added if
	// it is missing.
	Scopes []string

	// HTTPClient is used to reach the provider. Nil means a client with a
	// ten second timeout.
	HTTPClient *http.Client

	// Logger receives sign-in failures. Nil means slog's default.
	Logger *slog.Logger
}

// resolve validates the configuration, fills in defaults, and builds the signer.
func (c *Config) resolve() (jose.Signer, error) {
	var errs []error

	if err := checkURL(c.Issuer); err != nil {
		errs = append(errs, fmt.Errorf("Issuer: %w", err))
	}
	c.ExternalURL = strings.TrimSuffix(c.ExternalURL, "/")
	if err := checkURL(c.ExternalURL); err != nil {
		errs = append(errs, fmt.Errorf("ExternalURL: %w", err))
	} else if u, _ := url.Parse(c.ExternalURL); u.Path != "" {
		errs = append(errs, errors.New("ExternalURL: may not have a path"))
	}
	if c.ClientID == "" {
		errs = append(errs, errors.New("ClientID is required"))
	}
	if c.KeyID == "" {
		errs = append(errs, errors.New("KeyID is required"))
	}

	if len(c.Scopes) == 0 {
		c.Scopes = []string{"openid", "profile"}
	}
	if !slices.Contains(c.Scopes, "openid") {
		c.Scopes = append([]string{"openid"}, c.Scopes...)
	}
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{Timeout: providerTimeout}
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}

	var signer jose.Signer
	switch {
	case len(c.Key) > 0 && c.KeyFile != "":
		errs = append(errs, errors.New("set Key or KeyFile, not both"))
	case len(c.Key) == 0 && c.KeyFile == "":
		errs = append(errs, errors.New("Key or KeyFile is required"))
	default:
		key := c.Key
		var err error
		if c.KeyFile != "" {
			key, err = os.ReadFile(c.KeyFile)
		}
		if err == nil {
			signer, err = client.NewSignerFromPrivateKeyByte(key, c.KeyID)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("private key: %w", err))
		}
	}

	if len(errs) > 0 {
		return nil, fmt.Errorf("oidc: invalid configuration: %w", errors.Join(errs...))
	}
	return signer, nil
}

// checkURL accepts an absolute https URL, or http on a loopback address for
// development and tests.
func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%q is not an absolute URL without credentials, query, or fragment", raw)
	}
	if u.Scheme == "https" {
		return nil
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	if u.Scheme == "http" && (host == "localhost" || (ip != nil && ip.IsLoopback())) {
		return nil
	}
	return fmt.Errorf("%q must be https", raw)
}
