package oidc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/the-maldridge/webapp/db"
)

const (
	// logoutEvent marks a token as a back-channel logout token.
	logoutEvent = "http://schemas.openid.net/event/backchannel-logout"

	// logoutTokenAge is how old a logout token may be, and clockSkew how far
	// the provider's clock may differ from this one.
	logoutTokenAge = 5 * time.Minute
	clockSkew      = time.Minute
)

// logoutClaims is what a logout token says.
type logoutClaims struct {
	zoidc.LogoutTokenClaims
}

// SetSignatureAlgorithm lets the library's signature check take these claims.
func (*logoutClaims) SetSignatureAlgorithm(jose.SignatureAlgorithm) {}

// check holds the claims to OpenID Connect Back-Channel Logout 1.0, once the
// signature has shown who wrote them.
func (l *logoutClaims) check(issuer, clientID string, now time.Time) error {
	issued, expires := l.IssuedAt.AsTime(), l.Expiration.AsTime()
	// An ID token carries a nonce and no event, and must not pass for this.
	// The claim is refused whatever its value, null included.
	_, hasNonce := l.Claims["nonce"]
	_, isLogout := l.Events[logoutEvent].(map[string]any)
	switch {
	case l.Issuer != issuer:
		return fmt.Errorf("issued by %q", l.Issuer)
	case !slices.Contains(l.Audience, clientID):
		return fmt.Errorf("meant for %v", l.Audience)
	case issued.IsZero() || issued.After(now.Add(clockSkew)) || now.Sub(issued) > logoutTokenAge:
		return errors.New("not issued recently")
	case expires.IsZero() || !now.Before(expires.Add(clockSkew)):
		return errors.New("expired")
	case hasNonce:
		return errors.New("carries a nonce")
	case !isLogout:
		return errors.New("not a logout event")
	case l.SessionID == "" && l.Subject == "":
		return errors.New("names neither a session nor a subject")
	}
	return nil
}

// backchannelLogout ends the sessions the provider says are over. The call
// comes from the provider, not a browser: the signed token is the only
// credential.
func (c *Client) backchannelLogout(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	w.Header().Set("Cache-Control", "no-store")

	refuse := func(status int, cause error) {
		c.cfg.Logger.WarnContext(ctx, "oidc: refused a logout notice", "status", status, "error", cause)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error":"invalid_request"}` + "\n"))
	}

	provider, err := c.discover(ctx)
	if err != nil {
		refuse(http.StatusServiceUnavailable, err)
		return
	}
	verifier := provider.IDTokenVerifier()

	// Parsed and verified as the library does an ID token: the compact form
	// only, one signature, and the same algorithms.
	token := r.PostFormValue("logout_token")
	var claims logoutClaims
	payload, err := zoidc.ParseToken(token, &claims)
	if err != nil {
		refuse(http.StatusBadRequest, err)
		return
	}
	if err := zoidc.CheckSignature(ctx, token, payload, &claims, verifier.SupportedSignAlgs, verifier.KeySet); err != nil {
		refuse(http.StatusBadRequest, err)
		return
	}
	if err := claims.check(provider.Issuer(), c.cfg.ClientID, time.Now()); err != nil {
		refuse(http.StatusBadRequest, err)
		return
	}

	// A failure here answers 500, so that the provider tries again.
	if err := c.endSessions(ctx, &claims); err != nil {
		refuse(http.StatusInternalServerError, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// endSessions ends the session a logout names by "sid", or without one every
// session of its subject.
func (c *Client) endSessions(ctx context.Context, claims *logoutClaims) error {
	if claims.SessionID == "" {
		if err := c.svc.RevokeSessions(ctx, claims.Subject); err != nil {
			return err
		}
		_, err := db.G[Session](c.db()).Where("issuer = ? AND subject = ?", claims.Issuer, claims.Subject).Delete(ctx)
		return err
	}

	rows, err := db.G[Session](c.db()).Where("issuer = ? AND provider_sid = ?", claims.Issuer, claims.SessionID).Find(ctx)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if claims.Subject != "" && row.Subject != claims.Subject {
			continue
		}
		// Revoked before the row goes, so that a retry can still find it.
		if err := c.svc.RevokeSession(ctx, row.SessionID); err != nil {
			return err
		}
		if _, err := db.G[Session](c.db()).Where("session_id = ?", row.SessionID).Delete(ctx); err != nil {
			return err
		}
	}
	return nil
}
