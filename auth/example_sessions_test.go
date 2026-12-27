package auth_test

import (
	"context"
	"fmt"
	"log"
	"net/http"

	"github.com/the-maldridge/webapp/auth"
	"github.com/the-maldridge/webapp/db"
)

// ExampleWithSessionMechanism is a sign-in the application runs itself, such as
// one where what is typed is not the identity. It is compiled, not run.
func ExampleWithSessionMechanism() {
	var database *db.DB // opened with the Service's Models()

	svc, err := auth.New(database, auth.WithServerSessions(),
		auth.WithSessionMechanism("google"))
	if err != nil {
		log.Fatal(err)
	}

	// Called once the application has established who this is.
	signedIn := func(w http.ResponseWriter, r *http.Request, personID, name string) error {
		if err := svc.SetDisplayName(r.Context(), personID, "google", name); err != nil {
			return err
		}
		_, err := svc.IssueSession(r.Context(), w, auth.User{Identity: personID, AuthedBy: "google"})
		return err
	}
	_ = signedIn
}

// IssueSession returns the ID that ends the session later.
func ExampleService_IssueSession() {
	var svc *auth.Service // built with auth.WithServerSessions()
	var w http.ResponseWriter

	id, err := svc.IssueSession(context.Background(), w,
		auth.User{Identity: "ada", AuthedBy: "database"})
	if err != nil {
		return
	}

	// Later, to end that one session and no other.
	if err := svc.RevokeSession(context.Background(), id); err != nil {
		log.Print(err)
	}
}

// An application writing its own logout handler ends the session with
// EndSession.
func ExampleService_EndSession() {
	var svc *auth.Service

	logout := func(w http.ResponseWriter, r *http.Request) {
		if err := svc.EndSession(w, r); err != nil {
			// The cookies are cleared, but a copy would still work.
			log.Print(err)
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	}
	_ = logout
}

// Expired rows are trimmed as sessions are issued. PruneSessions is for a
// schedule of the application's own.
func ExampleService_PruneSessions() {
	var svc *auth.Service

	if err := svc.PruneSessions(context.Background()); err != nil {
		log.Print(err)
	}
}

// An application whose users all sign in somewhere else keeps no passwords.
func ExampleWithoutPasswords() {
	var database *db.DB

	svc, err := auth.New(database, auth.WithoutPasswords())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(svc.HasPasswords(), svc.BasicAuth())
}

// Passwords still work in the login handler, but an Authorization: Basic header
// no longer walks past whatever that handler checks.
func ExampleWithoutBasicAuth() {
	var database *db.DB

	svc, err := auth.New(database, auth.WithoutBasicAuth())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(svc.HasPasswords(), svc.BasicAuth())
}

// A Sealer protects a small value the browser carries. Sealing does not expire
// anything, so a real value carries its own expiry.
func ExampleService_Sealer() {
	var svc *auth.Service

	sealer, err := svc.Sealer("invite")
	if err != nil {
		return
	}
	value, err := sealer.Seal(map[string]string{"team": "1234"})
	if err != nil {
		return
	}

	var opened map[string]string
	if sealer.Open(value, &opened) {
		fmt.Println(opened["team"])
	}
}

// A page listing other people looks their names up in one call.
func ExampleService_DisplayNames() {
	var svc *auth.Service

	owners := []string{"0190b0c4-ada", "0190b0c4-grace"}
	names, err := svc.DisplayNames(context.Background(), owners)
	if err != nil {
		return
	}
	for _, id := range owners {
		name, ok := names[id]
		if !ok {
			name = id
		}
		fmt.Println(name)
	}
}

// The people an application knows only through sign-in have profiles and no
// accounts.
func ExampleService_Profiles() {
	var svc *auth.Service

	for _, mechanism := range svc.SessionMechanisms() {
		people, err := svc.Profiles(context.Background(), mechanism, 50, 0)
		if err != nil {
			return
		}
		for _, p := range people {
			fmt.Println(p.Identity, p.DisplayName)
		}
	}
}

// A handler greets a person by name when one is recorded.
func ExampleDisplayNameFrom() {
	greet := func(w http.ResponseWriter, r *http.Request) {
		if name, ok := auth.DisplayNameFrom(r); ok {
			fmt.Fprintf(w, "Hello, %s", name)
		}
	}
	_ = greet
}
