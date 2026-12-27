package oidctest_test

import (
	"testing"

	"github.com/the-maldridge/webapp/auth"
	"github.com/the-maldridge/webapp/oidc"
	"github.com/the-maldridge/webapp/oidc/oidctest"
	"github.com/the-maldridge/webapp/webapptest"
)

// ExampleNew is the body of an application's sign-in test. It is compiled, not
// run.
func ExampleNew() {
	var t *testing.T // the test's own

	app := webapptest.NewApp(t)
	provider := oidctest.New(t)
	svc := app.InstallAuth(auth.WithServerSessions(), auth.WithoutPasswords())

	sso, err := oidc.New(svc, provider.Register("tasks", "https://tasks.example.org"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sso.Install(app.App); err != nil {
		t.Fatal(err)
	}

	provider.SignInAs(oidctest.User{Subject: "0190b0c4-ada", Name: "Ada Lovelace"})
	provider.SignIn(app, "/")
}
