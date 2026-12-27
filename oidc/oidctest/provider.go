// Package oidctest is an OpenID Connect provider to test an application's
// sign-in against.
//
// It is the zitadel/oidc provider over an in-memory store, listening on a
// loopback address, so the application's requests are checked the way a real
// provider checks them. It is also stricter than the library alone: it requires
// PKCE with S256 and a nonce, and refuses a client assertion that has no jti, is
// reused, or lasts more than five minutes. Nobody types a password; a test says
// who is signing in.
//
//	provider := oidctest.New(t)
//	app := webapptest.NewApp(t)
//	svc := app.InstallAuth(auth.WithServerSessions(), auth.WithoutPasswords())
//	sso, err := oidc.New(svc, provider.Register("tasks", "https://tasks.example.org"))
//	...
//	sso.Install(app.App)
//	provider.SignInAs(oidctest.User{Subject: "u1", Name: "Ada"})
//	provider.SignIn(app, "/ui/tasks/")
package oidctest

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/the-maldridge/webapp/oidc"
	"github.com/the-maldridge/webapp/webapptest"
)

// maxAssertionLifetime is the longest client assertion accepted.
const maxAssertionLifetime = 5 * time.Minute

// User is a person the provider can sign in.
type User struct {
	// Subject is the "sub" claim.
	Subject string
	// Name is the "name" claim, omitted when empty.
	Name string
	// SessionID is the "sid" claim, omitted when empty.
	SessionID string
}

// Provider is a running test provider.
type Provider struct {
	t      testing.TB
	server *httptest.Server
	key    *signingKey

	mu         sync.Mutex
	clients    map[string]*client
	requests   map[string]*authRequest
	codes      map[string]string
	assertions map[string]bool
	user       *User
	wrongNonce bool
	serial     int
}

// New starts a provider and stops it when the test ends.
func New(t testing.TB) *Provider {
	t.Helper()

	private := generateKey(t)
	p := &Provider{
		t:          t,
		key:        &signingKey{key: private},
		clients:    map[string]*client{},
		requests:   map[string]*authRequest{},
		codes:      map[string]string{},
		assertions: map[string]bool{},
	}
	p.server = httptest.NewUnstartedServer(nil)
	issuer := "http://" + p.server.Listener.Addr().String()

	var cryptoKey [32]byte
	if _, err := rand.Read(cryptoKey[:]); err != nil {
		t.Fatalf("oidctest: %v", err)
	}
	provider, err := op.NewProvider(&op.Config{
		CryptoKey:               cryptoKey,
		CodeMethodS256:          true,
		AuthMethodPrivateKeyJWT: true,
	}, p, op.StaticIssuer(issuer), op.WithAllowInsecure())
	if err != nil {
		t.Fatalf("oidctest: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/login", p.login)
	mux.Handle(provider.TokenEndpoint().Relative(), p.checkAssertion(provider))
	mux.Handle("/", provider)
	p.server.Config.Handler = mux
	p.server.Start()
	t.Cleanup(p.server.Close)
	return p
}

// Issuer returns the provider's issuer URL.
func (p *Provider) Issuer() string { return p.server.URL }

// Register adds a client with a new key, and returns the configuration an
// application at externalURL uses to be that client.
func (p *Provider) Register(clientID, externalURL string) oidc.Config {
	p.t.Helper()

	private := generateKey(p.t)
	keyID := clientID + "-key"
	externalURL = strings.TrimSuffix(externalURL, "/")

	p.mu.Lock()
	defer p.mu.Unlock()
	p.clients[clientID] = &client{
		id:          clientID,
		keyID:       keyID,
		public:      &private.PublicKey,
		externalURL: externalURL,
	}
	return oidc.Config{
		Issuer:      p.Issuer(),
		ClientID:    clientID,
		KeyID:       keyID,
		ExternalURL: externalURL,
		Key: pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(private),
		}),
	}
}

// SignInAs sets who the provider signs in from now on. Until it is called every
// sign-in is refused with "access_denied".
func (p *Provider) SignInAs(u User) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.user = &u
}

// Deny makes the provider refuse to sign anyone in.
func (p *Provider) Deny() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.user = nil
}

// SendWrongNonce makes later ID tokens carry a nonce the application did not
// ask for, as a replayed token would.
func (p *Provider) SendWrongNonce() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.wrongNonce = true
}

// LogoutToken returns a logout token for a client, as the provider posts to
// oidc.BackChannelLogoutPath when the user's session ends. An edit may change
// the claims before they are signed, to make a token that should be refused.
func (p *Provider) LogoutToken(clientID string, u User, edit ...func(claims map[string]any)) string {
	p.t.Helper()

	p.mu.Lock()
	id := p.newID("logout-")
	p.mu.Unlock()

	now := time.Now()
	claims := map[string]any{
		"iss":    p.Issuer(),
		"aud":    clientID,
		"iat":    now.Unix(),
		"exp":    now.Add(2 * time.Minute).Unix(),
		"jti":    id,
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	}
	if u.Subject != "" {
		claims["sub"] = u.Subject
	}
	if u.SessionID != "" {
		claims["sid"] = u.SessionID
	}
	for _, fn := range edit {
		fn(claims)
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: p.key.key},
		(&jose.SignerOptions{}).WithType("logout+jwt").WithHeader("kid", p.key.ID()))
	if err != nil {
		p.t.Fatalf("oidctest: %v", err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		p.t.Fatalf("oidctest: %v", err)
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		p.t.Fatalf("oidctest: %v", err)
	}
	token, err := signed.CompactSerialize()
	if err != nil {
		p.t.Fatalf("oidctest: %v", err)
	}
	return token
}

// Authorize plays the browser's part at the provider. Given the URL the
// application redirected to, it returns the path and query the provider sends
// the browser back to.
func (p *Provider) Authorize(authURL string) string {
	p.t.Helper()

	browser := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	next := authURL
	for range 5 {
		if !strings.HasPrefix(next, p.Issuer()) {
			u, err := url.Parse(next)
			if err != nil {
				p.t.Fatalf("oidctest: %v", err)
			}
			return u.RequestURI()
		}
		resp, err := browser.Get(next)
		if err != nil {
			p.t.Fatalf("oidctest: %v", err)
		}
		_ = resp.Body.Close()
		location, err := resp.Location()
		if err != nil {
			p.t.Fatalf("oidctest: %s answered %d with no redirect", next, resp.StatusCode)
		}
		next = location.String()
	}
	p.t.Fatalf("oidctest: too many redirects from %s", authURL)
	return ""
}

// SignIn takes an application's client through a whole sign-in, returning the
// application's answer to the callback: normally a redirect to next.
func (p *Provider) SignIn(a *webapptest.App, next string) *http.Response {
	p.t.Helper()

	start := a.Get(oidc.LoginPath + "?next=" + url.QueryEscape(next))
	if start.StatusCode != http.StatusSeeOther {
		p.t.Fatalf("oidctest: %s answered %d, want a redirect", oidc.LoginPath, start.StatusCode)
	}
	return a.Get(p.Authorize(start.Header.Get("Location")))
}

// login stands in for the provider's sign-in page.
func (p *Provider) login(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")

	p.mu.Lock()
	defer p.mu.Unlock()
	req, ok := p.requests[id]
	if !ok {
		http.Error(w, "unknown request", http.StatusBadRequest)
		return
	}
	if p.user == nil {
		params := url.Values{"error": {"access_denied"}, "state": {req.request.State}}
		http.Redirect(w, r, req.request.RedirectURI+"?"+params.Encode(), http.StatusFound)
		return
	}
	req.user, req.authTime = *p.user, time.Now()
	http.Redirect(w, r, p.Issuer()+"/authorize/callback?id="+url.QueryEscape(id), http.StatusFound)
}

// checkAssertion enforces what a careful provider asks of a client assertion
// beyond what the library checks. The signature is left to the library.
func (p *Provider) checkAssertion(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := p.useAssertion(r.PostFormValue("client_assertion")); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error": "invalid_client", "error_description": err.Error(),
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (p *Provider) useAssertion(assertion string) error {
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		return errors.New("a client assertion is required")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return err
	}
	var claims struct {
		ID      string `json:"jti"`
		Issued  int64  `json:"iat"`
		Expires int64  `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return err
	}
	if claims.ID == "" || time.Duration(claims.Expires-claims.Issued)*time.Second > maxAssertionLifetime {
		return errors.New("the assertion needs a jti and a short lifetime")
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.assertions[claims.ID] {
		return errors.New("the assertion has been used before")
	}
	p.assertions[claims.ID] = true
	return nil
}

func generateKey(t testing.TB) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("oidctest: %v", err)
	}
	return key
}

func (p *Provider) newID(prefix string) string {
	p.serial++
	return prefix + strconv.Itoa(p.serial)
}

// The methods below implement the library's storage interface. They are
// exported because the interface requires it, and are not for tests to call.

var errUnsupported = errors.New("oidctest: not supported")

// CreateAuthRequest implements op.Storage.
func (p *Provider) CreateAuthRequest(_ context.Context, r *zoidc.AuthRequest, _ string) (op.AuthRequest, error) {
	if r.CodeChallenge == "" || r.CodeChallengeMethod != zoidc.CodeChallengeMethodS256 {
		return nil, zoidc.ErrInvalidRequest().WithDescription("PKCE with S256 is required")
	}
	if r.Nonce == "" {
		return nil, zoidc.ErrInvalidRequest().WithDescription("a nonce is required")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	req := &authRequest{id: p.newID("request-"), request: *r}
	if p.wrongNonce {
		req.request.Nonce = "not-the-nonce"
	}
	p.requests[req.id] = req
	return req, nil
}

// AuthRequestByID implements op.Storage.
func (p *Provider) AuthRequestByID(_ context.Context, id string) (op.AuthRequest, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if req, ok := p.requests[id]; ok {
		return req, nil
	}
	return nil, errors.New("oidctest: unknown request")
}

// AuthRequestByCode implements op.Storage.
func (p *Provider) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	p.mu.Lock()
	id := p.codes[code]
	p.mu.Unlock()
	return p.AuthRequestByID(ctx, id)
}

// SaveAuthCode implements op.Storage.
func (p *Provider) SaveAuthCode(_ context.Context, id, code string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.codes[code] = id
	return nil
}

// DeleteAuthRequest implements op.Storage. It is what makes a code single use.
func (p *Provider) DeleteAuthRequest(_ context.Context, id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.requests, id)
	return nil
}

// CreateAccessToken implements op.Storage.
func (p *Provider) CreateAccessToken(context.Context, op.TokenRequest) (string, time.Time, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.newID("token-"), time.Now().Add(5 * time.Minute), nil
}

// CreateAccessAndRefreshTokens implements op.Storage.
func (p *Provider) CreateAccessAndRefreshTokens(context.Context, op.TokenRequest, string) (string, string, time.Time, error) {
	return "", "", time.Time{}, errUnsupported
}

// TokenRequestByRefreshToken implements op.Storage.
func (p *Provider) TokenRequestByRefreshToken(context.Context, string) (op.RefreshTokenRequest, error) {
	return nil, errUnsupported
}

// TerminateSession implements op.Storage.
func (p *Provider) TerminateSession(context.Context, string, string) error { return nil }

// RevokeToken implements op.Storage.
func (p *Provider) RevokeToken(context.Context, string, string, string) *zoidc.Error { return nil }

// GetRefreshTokenInfo implements op.Storage.
func (p *Provider) GetRefreshTokenInfo(context.Context, string, string) (string, string, error) {
	return "", "", op.ErrInvalidRefreshToken
}

// SigningKey implements op.Storage.
func (p *Provider) SigningKey(context.Context) (op.SigningKey, error) { return p.key, nil }

// SignatureAlgorithms implements op.Storage.
func (p *Provider) SignatureAlgorithms(context.Context) ([]jose.SignatureAlgorithm, error) {
	return []jose.SignatureAlgorithm{jose.RS256}, nil
}

// KeySet implements op.Storage.
func (p *Provider) KeySet(context.Context) ([]op.Key, error) {
	return []op.Key{publicKey{p.key}}, nil
}

// GetClientByClientID implements op.Storage.
func (p *Provider) GetClientByClientID(_ context.Context, id string) (op.Client, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c, ok := p.clients[id]; ok {
		return c, nil
	}
	return nil, errors.New("oidctest: unknown client")
}

// AuthorizeClientIDSecret implements op.Storage.
func (p *Provider) AuthorizeClientIDSecret(context.Context, string, string) error {
	return errUnsupported
}

// SetUserinfoFromScopes implements op.Storage.
func (p *Provider) SetUserinfoFromScopes(context.Context, *zoidc.UserInfo, string, string, []string) error {
	return nil
}

// SetUserinfoFromRequest implements op.CanSetUserinfoFromRequest.
func (p *Provider) SetUserinfoFromRequest(_ context.Context, info *zoidc.UserInfo, r op.IDTokenRequest, scopes []string) error {
	req, ok := r.(*authRequest)
	if !ok {
		return errUnsupported
	}
	info.Subject = req.user.Subject
	if slices.Contains(scopes, zoidc.ScopeProfile) {
		info.Name = req.user.Name
	}
	if req.user.SessionID != "" {
		info.AppendClaims("sid", req.user.SessionID)
	}
	return nil
}

// SetUserinfoFromToken implements op.Storage.
func (p *Provider) SetUserinfoFromToken(context.Context, *zoidc.UserInfo, string, string, string) error {
	return errUnsupported
}

// SetIntrospectionFromToken implements op.Storage.
func (p *Provider) SetIntrospectionFromToken(context.Context, *zoidc.IntrospectionResponse, string, string, string) error {
	return errUnsupported
}

// GetPrivateClaimsFromScopes implements op.Storage.
func (p *Provider) GetPrivateClaimsFromScopes(context.Context, string, string, []string) (map[string]any, error) {
	return nil, nil
}

// GetKeyByIDAndClientID implements op.Storage.
func (p *Provider) GetKeyByIDAndClientID(_ context.Context, keyID, clientID string) (*jose.JSONWebKey, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c, ok := p.clients[clientID]
	if !ok || c.keyID != keyID {
		return nil, errors.New("oidctest: unknown key")
	}
	return &jose.JSONWebKey{Key: c.public, KeyID: keyID, Algorithm: string(jose.RS256), Use: "sig"}, nil
}

// ValidateJWTProfileScopes implements op.Storage.
func (p *Provider) ValidateJWTProfileScopes(context.Context, string, []string) ([]string, error) {
	return nil, errUnsupported
}

// Health implements op.Storage.
func (p *Provider) Health(context.Context) error { return nil }

type client struct {
	id, keyID   string
	public      *rsa.PublicKey
	externalURL string
}

func (c *client) GetID() string          { return c.id }
func (c *client) RedirectURIs() []string { return []string{c.externalURL + oidc.CallbackPath} }
func (c *client) PostLogoutRedirectURIs() []string {
	return []string{c.externalURL + "/"}
}
func (c *client) ApplicationType() op.ApplicationType  { return op.ApplicationTypeWeb }
func (c *client) AuthMethod() zoidc.AuthMethod         { return zoidc.AuthMethodPrivateKeyJWT }
func (c *client) AccessTokenType() op.AccessTokenType  { return op.AccessTokenTypeBearer }
func (c *client) IDTokenLifetime() time.Duration       { return 5 * time.Minute }
func (c *client) DevMode() bool                        { return false }
func (c *client) ClockSkew() time.Duration             { return 0 }
func (c *client) IsScopeAllowed(string) bool           { return false }
func (c *client) IDTokenUserinfoClaimsAssertion() bool { return true }
func (c *client) LoginURL(id string) string            { return "/login?id=" + url.QueryEscape(id) }
func (c *client) ResponseTypes() []zoidc.ResponseType {
	return []zoidc.ResponseType{zoidc.ResponseTypeCode}
}
func (c *client) GrantTypes() []zoidc.GrantType { return []zoidc.GrantType{zoidc.GrantTypeCode} }
func (c *client) RestrictAdditionalIdTokenScopes() func([]string) []string {
	return func(s []string) []string { return s }
}
func (c *client) RestrictAdditionalAccessTokenScopes() func([]string) []string {
	return func(s []string) []string { return s }
}

type authRequest struct {
	id       string
	request  zoidc.AuthRequest
	user     User
	authTime time.Time
}

func (a *authRequest) GetID() string                       { return a.id }
func (a *authRequest) GetACR() string                      { return "" }
func (a *authRequest) GetAMR() []string                    { return []string{"pwd"} }
func (a *authRequest) GetAudience() []string               { return []string{a.request.ClientID} }
func (a *authRequest) GetAuthTime() time.Time              { return a.authTime }
func (a *authRequest) GetClientID() string                 { return a.request.ClientID }
func (a *authRequest) GetNonce() string                    { return a.request.Nonce }
func (a *authRequest) GetRedirectURI() string              { return a.request.RedirectURI }
func (a *authRequest) GetResponseType() zoidc.ResponseType { return a.request.ResponseType }
func (a *authRequest) GetResponseMode() zoidc.ResponseMode { return a.request.ResponseMode }
func (a *authRequest) GetScopes() []string                 { return a.request.Scopes }
func (a *authRequest) GetState() string                    { return a.request.State }
func (a *authRequest) GetSubject() string                  { return a.user.Subject }
func (a *authRequest) Done() bool                          { return !a.authTime.IsZero() }
func (a *authRequest) GetCodeChallenge() *zoidc.CodeChallenge {
	return &zoidc.CodeChallenge{Challenge: a.request.CodeChallenge, Method: a.request.CodeChallengeMethod}
}

type signingKey struct{ key *rsa.PrivateKey }

func (k *signingKey) SignatureAlgorithm() jose.SignatureAlgorithm { return jose.RS256 }
func (k *signingKey) Key() any                                    { return k.key }
func (k *signingKey) ID() string                                  { return "provider-key" }

type publicKey struct{ *signingKey }

func (k publicKey) Algorithm() jose.SignatureAlgorithm { return jose.RS256 }
func (k publicKey) Use() string                        { return "sig" }
func (k publicKey) Key() any                           { return &k.key.PublicKey }
