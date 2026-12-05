package webapptest

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/the-maldridge/webapp/internal/tlsfixtures"
)

// liveShutdown bounds how long the cleanup Serve registers waits for
// in-flight requests.
const liveShutdown = 5 * time.Second

// Serve starts the application on a loopback port and returns its base URL,
// "http://127.0.0.1:<port>", or "https://" for an application configured with
// TLS.
//
// Most tests need no listener: Client drives the handler directly. Serve is
// for the ones that cannot do without one, chiefly a handler that hijacks the
// connection (a WebSocket upgrade), which an in-process response writer
// cannot support. The server is shut down by t.Cleanup.
//
// Shutdown does not close hijacked connections. Whatever owns them (a hub of
// WebSocket clients, say) must close them itself, and a t.Cleanup registered
// after Serve runs before the shutdown, which is the order that lets the
// server's wait end.
func (a *App) Serve() string {
	a.T.Helper()

	if a.live != "" {
		a.T.Fatal("Serve called twice; the application already listens on " + a.live)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		a.T.Fatalf("listen on a loopback port: %v", err)
	}
	served := make(chan error, 1)
	go func() { served <- a.ServeListener(ln) }()
	a.T.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), liveShutdown)
		defer cancel()
		if err := a.Shutdown(ctx); err != nil {
			a.T.Errorf("shut down the test server: %v", err)
		}
		if err := <-served; err != nil && !errors.Is(err, http.ErrServerClosed) {
			// ErrServerClosed is how a server this cleanup stopped ends,
			// including the race in which the shutdown wins before the
			// serving goroutine reaches the listener. Any other error is a
			// server that died on its own.
			a.T.Errorf("test server: %v", err)
		}
	})
	a.live = a.liveBaseURL(ln.Addr().String())
	return a.live
}

// liveBaseURL names the scheme the listener will actually speak, so a test
// that built its application with webapp.WithTLS does not get an http URL it
// cannot use.
func (a *App) liveBaseURL(addr string) string {
	if a.Config.TLS != nil {
		return "https://" + addr
	}
	return "http://" + addr
}

// LiveClient returns a client for the server Serve started. It shares
// Client's cookies, so a SignIn or a request through either client is seen by
// the other, and like Client it does not follow redirects.
//
// For a TLS application built by NewAppTLS the client trusts that
// application's own authority, since an ordinary client would fail the
// handshake against a certificate no public root signed.
func (a *App) LiveClient() *http.Client {
	a.T.Helper()

	if a.live == "" {
		a.T.Fatal("LiveClient needs a server: call Serve first")
	}
	if a.tlsFix != nil {
		return a.liveClient(tlsfixtures.NoCertTLSConfig(a.T, a.tlsFix), true)
	}
	return &http.Client{
		Jar: sharedJar{a: a},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// sharedJar files the cookies of the loopback server under the in-process
// client's host, so the two clients are one browser. Cookies the
// application marks Secure are still sent: the jar is asked for the https
// test host, and a test server on loopback is not the place to enforce
// transport security.
type sharedJar struct{ a *App }

func (j sharedJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.a.jar().SetCookies(baseURL(u.Path), cookies)
}

func (j sharedJar) Cookies(u *url.URL) []*http.Cookie {
	return j.a.jar().Cookies(baseURL(u.Path))
}
