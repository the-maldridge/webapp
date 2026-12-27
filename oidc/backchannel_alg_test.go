package oidc_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/the-maldridge/webapp/auth"
	"github.com/the-maldridge/webapp/oidc"
	"github.com/the-maldridge/webapp/oidc/oidctest"
	"github.com/the-maldridge/webapp/webapptest"
)

// A logout notice is held to the same signing algorithms as an ID token. The
// test provider only signs with RS256, so this serves a key set of its own.
func TestLogoutNoticeAlgorithms(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	for alg, tc := range map[jose.SignatureAlgorithm]struct {
		key  crypto.Signer
		want int
	}{
		jose.RS256: {rsaKey, http.StatusOK},
		jose.PS256: {rsaKey, http.StatusOK},
		jose.ES256: {ecKey, http.StatusOK},
		jose.RS512: {rsaKey, http.StatusBadRequest},
	} {
		t.Run(string(alg), func(t *testing.T) {
			var issuer string
			mux := http.NewServeMux()
			mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"issuer":                 issuer,
					"authorization_endpoint": issuer + "/authorize",
					"token_endpoint":         issuer + "/token",
					"jwks_uri":               issuer + "/keys",
				})
			})
			mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
					{Key: tc.key.Public(), KeyID: "k1", Algorithm: string(alg), Use: "sig"},
				}})
			})
			server := httptest.NewServer(mux)
			t.Cleanup(server.Close)
			issuer = server.URL

			app := webapptest.NewApp(t)
			svc := app.InstallAuth(auth.WithServerSessions(), auth.WithoutPasswords())
			cfg := oidctest.New(t).Register("tasks", appURL)
			cfg.Issuer = issuer
			sso, err := oidc.New(svc, cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := sso.Install(app.App); err != nil {
				t.Fatal(err)
			}

			signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: tc.key},
				(&jose.SignerOptions{}).WithHeader("kid", "k1"))
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			payload, err := json.Marshal(map[string]any{
				"iss": issuer, "aud": "tasks", "sid": "s1",
				"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
				"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
			})
			if err != nil {
				t.Fatal(err)
			}
			signed, err := signer.Sign(payload)
			if err != nil {
				t.Fatal(err)
			}
			token, err := signed.CompactSerialize()
			if err != nil {
				t.Fatal(err)
			}

			if got := notify(t, app.Serve(), token); got != tc.want {
				t.Errorf("answered %d, want %d", got, tc.want)
			}
		})
	}
}

// Only the compact form is a token. The same signed content as JSON is not.
func TestLogoutNoticeAsJSONIsRefused(t *testing.T) {
	f, base := signedIn(t)
	parts := strings.Split(f.provider.LogoutToken("tasks", ada), ".")
	body, err := json.Marshal(map[string]string{
		"protected": parts[0], "payload": parts[1], "signature": parts[2],
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := notify(t, base, string(body)); got != http.StatusBadRequest {
		t.Errorf("answered %d, want 400", got)
	}
	f.wantStatus(t, f.app.Get("/private"), http.StatusOK)
}
