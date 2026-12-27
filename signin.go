package webapp

// SignInLink is one link on the sign-in page. The application that renders the
// theme's login.p2 supplies them, in two lists:
//
//   - signInProviders are other ways to sign in, such as an external identity
//     provider, drawn as buttons beside the password form.
//   - signInLinks are related pages, such as resetting a password or creating
//     an account.
//
// The page also takes usernameLabel, for an application where what is typed is
// more than a username:
//
//	app.View(w, r, "@core/login.p2", webapp.Context{
//		"action":          "/login",
//		"usernameLabel":   "Username or email",
//		"signInProviders": []webapp.SignInLink{{Label: "Sign in with Google", Href: "/login/google"}},
//		"signInLinks":     []webapp.SignInLink{{Label: "Forgot your password?", Href: "/reset"}},
//	})
//
// An Href that has to return the visitor somewhere carries that itself, in its
// query: a theme adds nothing to it.
type SignInLink struct {
	Label string
	Href  string
}
