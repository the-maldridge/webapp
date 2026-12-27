package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWithoutBasicAuth(t *testing.T) {
	ctx := context.Background()
	const password = "a-long-enough-password"

	for _, tc := range []struct {
		name      string
		opts      []Option
		status    int
		challenge bool
	}{
		{name: "by default", status: http.StatusOK, challenge: true},
		{name: "turned off", opts: []Option{WithoutBasicAuth()}, status: http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := newTestService(t, tc.opts...)
			if _, err := svc.CreateAccount(ctx, "ada", password); err != nil {
				t.Fatalf("CreateAccount: %v", err)
			}
			h := svc.Middleware()(svc.RequireLogin()(okHandler("in")))

			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.SetBasicAuth("ada", password)
			if got := serve(h, r).Code; got != tc.status {
				t.Errorf("with a Basic header: status %d, want %d", got, tc.status)
			}
			anonymous := serve(h, httptest.NewRequest(http.MethodGet, "/", nil))
			if got := anonymous.Header().Get("WWW-Authenticate") != ""; got != tc.challenge {
				t.Errorf("challenge sent = %v, want %v", got, tc.challenge)
			}

			// The password itself keeps working.
			if _, err := svc.Authenticate(ctx, "ada", password); err != nil {
				t.Errorf("Authenticate: %v", err)
			}
		})
	}
}
