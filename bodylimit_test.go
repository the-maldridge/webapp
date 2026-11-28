package webapp_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/the-maldridge/webapp"
	"github.com/the-maldridge/webapp/webapptest"
)

// uploadApp is a signed-in application with a raised body limit on
// POST /upload, whose handler reports the size and digest of the body it
// read and whether anything parsed it first, and a form at POST /form.
func uploadApp(t *testing.T, opts ...webapp.Option) *webapptest.App {
	t.Helper()
	a := webapptest.NewApp(t, opts...)
	a.InstallAuth()
	a.Route("/", func(r webapp.Router) {
		r.Use(a.RequireLogin())
		r.Get("/page", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("page")) })
		r.Post("/upload", func(w http.ResponseWriter, req *http.Request) {
			b, err := io.ReadAll(req.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
				return
			}
			fmt.Fprintf(w, "%d %x parsed=%t", len(b), sha256.Sum256(b), req.MultipartForm != nil)
		})
		r.Post("/form", func(w http.ResponseWriter, req *http.Request) {
			if err := req.ParseForm(); err != nil {
				http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
				return
			}
			_, _ = w.Write([]byte("ok"))
		})
	})
	a.SignIn("alice")
	webapptest.Body(t, a.Get("/page")) // collect a CSRF token
	return a
}

// multipartUpload builds a multipart body: the CSRF field (first or last)
// and a file of n bytes.
func multipartUpload(t *testing.T, token string, n int, tokenFirst bool) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	field := func() {
		if err := mw.WriteField("csrf_token", token); err != nil {
			t.Fatal(err)
		}
	}
	if tokenFirst {
		field()
	}
	fw, err := mw.CreateFormFile("file", "big.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(bytes.Repeat([]byte("x"), n)); err != nil {
		t.Fatal(err)
	}
	if !tokenFirst {
		field()
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), mw.FormDataContentType()
}

func TestRouteBodyLimit(t *testing.T) {
	a := uploadApp(t, webapp.WithRouteBodyLimit(http.MethodPost, "/upload", 4<<20))
	big := 2 << 20 // over the 1 MiB default, under the route's limit

	body, ct := multipartUpload(t, a.CSRFToken(), big, true)
	resp := a.Post("/upload", ct, bytes.NewReader(body))
	got := webapptest.Body(t, resp)
	want := fmt.Sprintf("%d %x parsed=false", len(body), sha256.Sum256(body))
	if resp.StatusCode != http.StatusOK || got != want {
		t.Fatalf("upload = %d %q, want 200 %q", resp.StatusCode, got, want)
	}

	// The same size to an ordinary form is refused: the default still holds
	// everywhere else.
	resp = a.PostForm("/form", "x="+strings.Repeat("y", big))
	if webapptest.Body(t, resp); resp.StatusCode == http.StatusOK {
		t.Error("a 2 MiB form was accepted under the 1 MiB default")
	}

	// Past the route's own limit is refused too.
	body, ct = multipartUpload(t, a.CSRFToken(), 5<<20, true)
	resp = a.Post("/upload", ct, bytes.NewReader(body))
	if webapptest.Body(t, resp); resp.StatusCode == http.StatusOK {
		t.Error("an upload over the route's limit was accepted")
	}
}

func TestRouteBodyLimitValidates(t *testing.T) {
	for _, opt := range []webapp.Option{
		webapp.WithRouteBodyLimit(http.MethodPost, "/upload", 0),
		webapp.WithRouteBodyLimit("", "/upload", 1),
		webapp.WithRouteBodyLimit(http.MethodPost, "upload", 1),
	} {
		if _, err := webapp.New(webapp.WithEnvPrefix("BODYLIMIT"), opt); err == nil {
			t.Error("an invalid route body limit was accepted")
		}
	}
}

// TestCSRFDoesNotSpoolMultipart checks that the CSRF check reads the token
// from the start of a multipart body without parsing the rest: the handler
// gets the body byte for byte, and nothing is written to the temporary
// directory on the way.
func TestCSRFDoesNotSpoolMultipart(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	a := uploadApp(t, webapp.WithRouteBodyLimit(http.MethodPost, "/upload", 64<<20))

	body, ct := multipartUpload(t, a.CSRFToken(), 40<<20, true)
	resp := a.Post("/upload", ct, bytes.NewReader(body))
	got := webapptest.Body(t, resp)
	want := fmt.Sprintf("%d %x parsed=false", len(body), sha256.Sum256(body))
	if resp.StatusCode != http.StatusOK || got != want {
		t.Fatalf("upload = %d %q, want 200 %q", resp.StatusCode, got, want)
	}
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Errorf("the request spooled %d files to TMPDIR", len(entries))
	}

	// A token after the file is not looked for.
	body, ct = multipartUpload(t, a.CSRFToken(), 1024, false)
	resp = a.Post("/upload", ct, bytes.NewReader(body))
	if webapptest.Body(t, resp); resp.StatusCode != http.StatusForbidden {
		t.Errorf("token after the file = %d, want 403", resp.StatusCode)
	}

	// The header leaves the body alone whatever its order.
	req, err := http.NewRequest(http.MethodPost, "/upload", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", ct)
	req.Header.Set("X-CSRF-Token", a.CSRFToken())
	resp = a.Do(req)
	if webapptest.Body(t, resp); resp.StatusCode != http.StatusOK {
		t.Errorf("header token = %d, want 200", resp.StatusCode)
	}
}
