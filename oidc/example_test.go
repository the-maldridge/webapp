package oidc_test

import (
	"log"

	"github.com/the-maldridge/webapp"
	"github.com/the-maldridge/webapp/auth"
	"github.com/the-maldridge/webapp/oidc"
)

// ExampleNew signs an application's users in through a provider. It is
// compiled, not run.
func ExampleNew() {
	app, err := webapp.New(webapp.WithEnvPrefix("TASKS"))
	if err != nil {
		log.Fatal(err)
	}
	defer app.Close()

	svc, err := auth.New(app.DB, auth.WithServerSessions(), auth.WithoutPasswords())
	if err != nil {
		log.Fatal(err)
	}
	if err := app.InstallAuth(svc); err != nil {
		log.Fatal(err)
	}

	sso, err := oidc.New(svc, oidc.Config{
		Issuer:      "https://id.example.org",
		ClientID:    "tasks",
		KeyID:       "2027-01",
		KeyFile:     "/run/secrets/oidc.pem",
		ExternalURL: "https://tasks.example.org",
	})
	if err != nil {
		log.Fatal(err)
	}
	if err := sso.Install(app); err != nil {
		log.Fatal(err)
	}
}
