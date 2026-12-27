// Package oidc signs users of a webapp application in through an OpenID Connect
// provider.
//
// It runs the authorization code flow with PKCE, authenticating to the provider
// with a signed assertion (private_key_jwt) and not a shared secret, and then
// issues an ordinary webapp session. The session's identity is the ID token's
// subject and its AuthedBy is auth.MechanismOIDC, so permissions are granted to
// it in auth_groups like any other identity's. The provider's groups and roles
// are not read.
//
// An application installs it after authentication, which must have server-side
// sessions so that a session can be ended from outside the browser:
//
//	svc, err := auth.New(app.DB, auth.WithServerSessions(), auth.WithoutPasswords())
//	...
//	app.InstallAuth(svc)
//
//	sso, err := oidc.New(svc, oidc.Config{
//		Issuer:      "https://id.example.org",
//		ClientID:    "tasks",
//		KeyID:       "2027-01",
//		KeyFile:     "/run/secrets/oidc.pem",
//		ExternalURL: "https://tasks.example.org",
//	})
//	...
//	sso.Install(app)
//
// This serves LoginPath, CallbackPath, and LogoutPath, and points the
// application's sign-in and sign-out links at them. The oidctest package is a
// provider to test against.
//
// # What it does not do
//
// Back-channel logout is not received yet: signing out at the provider leaves
// this application's session until it expires. Access tokens are neither kept
// nor checked, and there are no refresh tokens.
package oidc
