package oidc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"golang.org/x/oauth2"

	"github.com/the-maldridge/webapp"
	"github.com/the-maldridge/webapp/auth"
	"github.com/the-maldridge/webapp/db"
)

// The routes Install serves.
const (
	// LoginPath starts signing in. Its "next" parameter is the local path to
	// return to.
	LoginPath = "/auth/login"

	// CallbackPath is where the provider sends the browser back.
	CallbackPath = "/auth/callback"

	// LogoutPath ends the session here and at the provider. It only accepts
	// POST.
	LogoutPath = "/auth/logout"

	// BackChannelLogoutPath is where the provider posts that a session has
	// ended. Register it with the provider, which has to be able to reach it.
	BackChannelLogoutPath = "/auth/backchannel-logout"
)

// Client signs users in through one provider. Build it with New and attach it
// with Install.
type Client struct {
	svc    *auth.Service
	cfg    Config
	signer jose.Signer
	sealer *auth.Sealer

	app *webapp.App

	// mu guards provider, which is discovered on first use.
	mu       sync.Mutex
	provider rp.RelyingParty
}

// New checks the configuration and builds a Client. It does not contact the
// provider, so an application can start while the provider is down.
func New(svc *auth.Service, cfg Config) (*Client, error) {
	if svc == nil {
		return nil, errors.New("oidc: New requires an auth service")
	}
	if !svc.ServerSessions() {
		return nil, errors.New("oidc: the auth service needs auth.WithServerSessions, " +
			"or a session could not be ended from outside the browser")
	}
	signer, err := cfg.resolve()
	if err != nil {
		return nil, err
	}
	sealer, err := svc.Sealer("webapp/oidc/flow")
	if err != nil {
		return nil, err
	}
	return &Client{svc: svc, cfg: cfg, signer: signer, sealer: sealer}, nil
}

// Models returns the models the Client needs. Install registers them.
func (c *Client) Models() []any { return []any{Session{}} }

// Install creates the Client's table, serves its routes, and points the
// application's sign-in and sign-out links at them. Call it after
// App.InstallAuth, with the same service.
func (c *Client) Install(app *webapp.App) error {
	if app == nil || app.AuthService() != c.svc {
		return errors.New("oidc: call App.InstallAuth with this Client's service before Install")
	}
	if c.app != nil {
		return errors.New("oidc: Install called twice")
	}
	if err := app.RegisterComponent(c); err != nil {
		return fmt.Errorf("oidc: %w", err)
	}
	if err := app.SetSignInRoutes(LoginPath, LogoutPath); err != nil {
		return fmt.Errorf("oidc: %w", err)
	}
	c.app = app

	app.Route("/auth", func(r webapp.Router) {
		r.Get("/login", c.login)
		r.Get("/callback", c.callback)
		r.Post("/logout", c.logout)
		r.Post("/backchannel-logout", c.backchannelLogout)
	})
	return nil
}

type nonceKey struct{}

// discover returns the provider, reading its configuration the first time. A
// failure is not remembered, so the next request tries again.
func (c *Client) discover(ctx context.Context) (rp.RelyingParty, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.provider != nil {
		return c.provider, nil
	}

	provider, err := rp.NewRelyingPartyOIDC(ctx, c.cfg.Issuer, c.cfg.ClientID, "",
		c.cfg.ExternalURL+CallbackPath, c.cfg.Scopes,
		rp.WithHTTPClient(c.cfg.HTTPClient),
		// Stated, not detected. Detection retries a refused request in
		// another style, presenting a single-use assertion twice.
		rp.WithAuthStyle(oauth2.AuthStyleInParams),
		rp.WithVerifierOpts(rp.WithNonce(func(ctx context.Context) string {
			nonce, _ := ctx.Value(nonceKey{}).(string)
			return nonce
		})),
	)
	if err != nil {
		return nil, fmt.Errorf("oidc: discovery of %s failed: %w", c.cfg.Issuer, err)
	}
	c.provider = provider
	return provider, nil
}

func (c *Client) db() *db.DB { return c.app.DB }

// fail renders an error page. The detail goes to the log: a response that
// explains why a token was refused helps whoever forged it.
func (c *Client) fail(w http.ResponseWriter, r *http.Request, status int, message string, cause error) {
	c.cfg.Logger.WarnContext(r.Context(), "oidc: "+message, "status", status, "error", cause)
	c.app.Fail(w, r, status, errors.New(message))
}
