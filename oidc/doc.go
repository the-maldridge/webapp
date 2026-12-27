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
// BackChannelLogoutPath receives the provider's notice that a session has
// ended, so that signing out there, or being signed out by an administrator,
// ends the session here. It only works if the provider is told the address and
// can reach it. Without that a session lasts until it expires.
//
// # What it does not do
//
// Access tokens are neither kept nor checked, and there are no refresh tokens.
package oidc
