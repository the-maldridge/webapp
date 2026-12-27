package webapp_test

import (
	"log"

	"github.com/the-maldridge/webapp"
)

// ExampleApp_SetSignInRoutes is for an application that does not sign people in
// at /login. It is compiled, not run.
func ExampleApp_SetSignInRoutes() {
	a, err := webapp.New(webapp.WithEnvPrefix("TASKS"))
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()

	if err := a.SetSignInRoutes("/sso/login", "/sso/logout"); err != nil {
		log.Fatal(err)
	}
}
