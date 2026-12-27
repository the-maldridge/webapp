package oidc

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/client"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/oauth2"

	"github.com/the-maldridge/webapp/auth"
	"github.com/the-maldridge/webapp/db"
)

const (
	// flowLifetime is how long a person has to finish signing in.
	flowLifetime = 10 * time.Minute

	// assertionLifetime is how long a client assertion is good for. It is
	// used once, immediately.
	assertionLifetime = time.Minute
)

// flow is what a sign-in in progress remembers, sealed into a cookie.
type flow struct {
	State    string
	Nonce    string
	Verifier string
	Next     string
	Expires  time.Time
}

// flowCookie names the cookie for one sign-in. Each has its own, so that tabs
// restored together after a session expired do not overwrite one another. The
// __Host- prefix stops a sibling subdomain planting one, which would sign a
// visitor in as whoever planted it.
func (c *Client) flowCookie(state string) *http.Cookie {
	policy := c.svc.CookiePolicy()
	name := c.svc.CookieName() + "_oidc_"
	if len(state) >= 8 {
		name += state[:8]
	}
	if policy.Secure {
		name = "__Host-" + name
	}
	return &http.Cookie{
		Name:     name,
		Path:     "/",
		HttpOnly: true,
		Secure:   policy.Secure,
		// Lax, whatever the session uses: the callback is a navigation from
		// the provider's site, and Strict would withhold the cookie.
		SameSite: http.SameSiteLaxMode,
	}
}

func (c *Client) login(w http.ResponseWriter, r *http.Request) {
	provider, err := c.discover(r.Context())
	if err != nil {
		c.fail(w, r, http.StatusServiceUnavailable, "sign-in is unavailable, try again shortly", err)
		return
	}

	// GenerateVerifier is 256 random bits in URL-safe form, which serves for
	// the state and the nonce as well.
	f := flow{
		State:    oauth2.GenerateVerifier(),
		Nonce:    oauth2.GenerateVerifier(),
		Verifier: oauth2.GenerateVerifier(),
		Next:     auth.SafeNext(r.URL.Query().Get("next"), "/"),
		Expires:  time.Now().Add(flowLifetime),
	}
	sealed, err := c.sealer.Seal(f)
	if err != nil {
		c.fail(w, r, http.StatusInternalServerError, "could not start sign-in", err)
		return
	}
	cookie := c.flowCookie(f.State)
	cookie.Value = sealed
	cookie.MaxAge = int(flowLifetime.Seconds())
	http.SetCookie(w, cookie)

	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, provider.OAuthConfig().AuthCodeURL(f.State,
		oauth2.S256ChallengeOption(f.Verifier),
		oauth2.SetAuthURLParam("nonce", f.Nonce),
	), http.StatusSeeOther)
}

// takeFlow reads and discards the sign-in a callback belongs to.
func (c *Client) takeFlow(w http.ResponseWriter, r *http.Request, state string) (flow, error) {
	var f flow
	if state == "" {
		return f, errors.New("no state parameter")
	}
	cookie := c.flowCookie(state)
	got, err := r.Cookie(cookie.Name)
	if err != nil {
		return f, errors.New("no sign-in is in progress in this browser")
	}
	if !c.sealer.Open(got.Value, &f) {
		return f, errors.New("sign-in cookie could not be opened")
	}
	if subtle.ConstantTimeCompare([]byte(f.State), []byte(state)) != 1 {
		return f, errors.New("state does not match")
	}
	cookie.MaxAge = -1
	http.SetCookie(w, cookie)
	if !time.Now().Before(f.Expires) {
		return f, errors.New("sign-in took too long")
	}
	return f, nil
}

func (c *Client) callback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()

	f, err := c.takeFlow(w, r, q.Get("state"))
	if err != nil {
		c.fail(w, r, http.StatusBadRequest, "that sign-in link has expired, try signing in again", err)
		return
	}
	if code := q.Get("error"); code != "" {
		c.fail(w, r, http.StatusForbidden, "sign-in was not completed",
			errors.New(code+": "+q.Get("error_description")))
		return
	}

	tokens, err := c.exchange(r.Context(), q.Get("code"), f)
	if err != nil {
		c.fail(w, r, http.StatusBadGateway, "sign-in failed", err)
		return
	}
	if err := c.establish(w, r, tokens); err != nil {
		c.fail(w, r, http.StatusInternalServerError, "sign-in failed", err)
		return
	}
	http.Redirect(w, r, f.Next, http.StatusSeeOther)
}

// exchange trades the code for tokens. The library verifies the ID token's
// signature, issuer, audience, expiry, and nonce.
func (c *Client) exchange(ctx context.Context, code string, f flow) (*zoidc.Tokens[*zoidc.IDTokenClaims], error) {
	if code == "" {
		return nil, errors.New("no code parameter")
	}
	provider, err := c.discover(ctx)
	if err != nil {
		return nil, err
	}
	// Built here because the library's callback handler makes one good for an
	// hour. This one carries a jti, so a provider can refuse a second use.
	assertion, err := client.SignedJWTProfileAssertion(c.cfg.ClientID, []string{provider.Issuer()}, assertionLifetime, c.signer)
	if err != nil {
		return nil, err
	}
	return rp.CodeExchange[*zoidc.IDTokenClaims](
		context.WithValue(ctx, nonceKey{}, f.Nonce), code, provider,
		rp.WithCodeVerifier(f.Verifier),
		rp.WithClientAssertionJWT(assertion))
}

// establish turns verified tokens into a session.
func (c *Client) establish(w http.ResponseWriter, r *http.Request, tokens *zoidc.Tokens[*zoidc.IDTokenClaims]) error {
	ctx := r.Context()
	claims := tokens.IDTokenClaims

	// webapp folds identities to lower case. A subject that changes when
	// folded could collide with another, so it is refused.
	sub := claims.Subject
	if sub == "" || sub != strings.ToLower(strings.TrimSpace(sub)) {
		return errors.New("the subject is not usable as an identity: it must be lower case without surrounding space")
	}

	// A browser signing in again has no further use for its old session.
	if old := c.svc.Info(r).SessionID; old != "" {
		if err := c.svc.RevokeSession(ctx, old); err != nil {
			return err
		}
	}

	name := claims.Name
	if name == "" {
		name = claims.PreferredUsername
	}
	if name != "" {
		if err := c.svc.SetDisplayName(ctx, sub, auth.MechanismOIDC, name); err != nil {
			c.cfg.Logger.WarnContext(ctx, "oidc: could not record a display name", "error", err)
		}
	}

	now := time.Now().UTC()
	if _, err := db.G[Session](c.db()).Where("expires_at <= ?", now).Delete(ctx); err != nil {
		c.cfg.Logger.WarnContext(ctx, "oidc: could not prune expired sessions", "error", err)
	}

	id, err := c.svc.IssueSession(ctx, w, auth.User{Identity: sub, AuthedBy: auth.MechanismOIDC})
	if err != nil {
		return err
	}
	err = db.G[Session](c.db()).Create(ctx, &Session{
		SessionID:   id,
		Issuer:      claims.Issuer,
		ProviderSID: claims.SessionID,
		Subject:     sub,
		IDToken:     tokens.IDToken,
		ExpiresAt:   now.Add(c.svc.SessionLifetime()),
	})
	if err != nil {
		// Without the row a logout from the provider could not find this
		// session, so it must not stand.
		c.svc.ClearSession(w)
		return errors.Join(err, c.svc.RevokeSession(ctx, id))
	}
	return nil
}

func (c *Client) logout(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	var hint string
	if id := c.svc.Info(r).SessionID; id != "" {
		row, err := db.G[Session](c.db()).Where("session_id = ?", id).First(ctx)
		if err == nil {
			hint = row.IDToken
			if _, err := db.G[Session](c.db()).Where("session_id = ?", id).Delete(ctx); err != nil {
				c.cfg.Logger.WarnContext(ctx, "oidc: could not delete a session", "error", err)
			}
		}
	}
	if err := c.svc.EndSession(w, r); err != nil {
		c.cfg.Logger.ErrorContext(ctx, "oidc: signed out but could not revoke the session", "error", err)
	}

	// Without the provider the best that can be done is to be signed out here.
	target := "/"
	if provider, err := c.discover(ctx); err != nil {
		c.cfg.Logger.WarnContext(ctx, "oidc: could not sign out at the provider", "error", err)
	} else if end, err := url.Parse(provider.GetEndSessionEndpoint()); err == nil && end.Host != "" {
		params := end.Query()
		params.Set("client_id", c.cfg.ClientID)
		params.Set("post_logout_redirect_uri", c.cfg.ExternalURL+"/")
		if hint != "" {
			params.Set("id_token_hint", hint)
		}
		end.RawQuery = params.Encode()
		target = end.String()
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, http.StatusSeeOther)
}
