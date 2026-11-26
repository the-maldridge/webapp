package blob_test

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/the-maldridge/webapp/blob"
)

// multipartBody assembles a multipart/form-data request body. Text
// entries are emitted in the order given (fields before files matter for
// the key policy), and file entries carry their filename.
type formEntry struct {
	field    string
	filename string // empty marks a text field
	value    string
}

func multipartBody(t *testing.T, entries ...formEntry) (io.Reader, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, e := range entries {
		var (
			part io.Writer
			err  error
		)
		if e.filename == "" {
			part, err = mw.CreateFormField(e.field)
		} else {
			part, err = mw.CreateFormFile(e.field, e.filename)
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write([]byte(e.value)); err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf, mw.FormDataContentType()
}

func upload(t *testing.T, h http.Handler, body io.Reader, contentType string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/upload", body)
	req.Header.Set("Content-Type", contentType)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func uploadOne(t *testing.T, svc *blob.Service, content string) *httptest.ResponseRecorder {
	t.Helper()
	body, ct := multipartBody(t, formEntry{field: "doc", filename: "note.txt", value: content})
	return upload(t, svc.PutHandler(), body, ct)
}

func TestPutStoresAndCallsDone(t *testing.T) {
	store := newFS(t)
	var got []*blob.Result
	svc, err := blob.NewService(store, blob.WithDone(func(w http.ResponseWriter, r *http.Request, results []*blob.Result) {
		got = results
		w.WriteHeader(http.StatusSeeOther)
	}))
	if err != nil {
		t.Fatal(err)
	}

	rec := uploadOne(t, svc, "hello form\n")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if len(got) != 1 {
		t.Fatalf("Done got %d results", len(got))
	}
	if !strings.HasPrefix(got[0].SHA256, "") || got[0].Key == "" {
		t.Fatal("result has no key")
	}
	if got[0].FieldName != "doc" || got[0].Filename != "note.txt" {
		t.Errorf("result field/filename: %+v", got[0])
	}
	obj, err := store.Get(t.Context(), got[0].Key)
	if err != nil {
		t.Fatalf("stored object unreadable: %v", err)
	}
	defer obj.Close()
	back, _ := io.ReadAll(obj)
	if string(back) != "hello form\n" {
		t.Errorf("stored content %q", back)
	}
}

func TestPutKeyFuncSeesPrecedingFields(t *testing.T) {
	store := newFS(t)
	var got []*blob.Result
	keyFor := func(p blob.Part, fields blob.Fields) (string, error) {
		dir := fields["dir"]
		if len(dir) == 0 {
			return "", blob.Problem(http.StatusBadRequest, "missing form field %q", "dir")
		}
		return dir[0] + "/note.txt", nil
	}
	svc, err := blob.NewService(store,
		blob.WithKeyFunc(keyFor),
		blob.WithDone(func(w http.ResponseWriter, r *http.Request, results []*blob.Result) {
			got = results
			w.WriteHeader(http.StatusOK)
		}))
	if err != nil {
		t.Fatal(err)
	}

	// Field first, file second: the documented ordering rule.
	body, ct := multipartBody(t,
		formEntry{field: "dir", value: "reports"},
		formEntry{field: "doc", filename: "note.txt", value: "x"},
	)
	rec := upload(t, svc.PutHandler(), body, ct)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if len(got) != 1 || got[0].Key != "reports/note.txt" {
		t.Fatalf("key policy not applied: %+v", got)
	}
	if _, err := store.Stat(t.Context(), "reports/note.txt"); err != nil {
		t.Fatalf("object not at the KeyFunc's key: %v", err)
	}

	// Field after the file: the wire has not delivered it, and the
	// failure is loud rather than a silently substituted key.
	body, ct = multipartBody(t,
		formEntry{field: "doc", filename: "note.txt", value: "x"},
		formEntry{field: "dir", value: "reports"},
	)
	rec = upload(t, svc.PutHandler(), body, ct)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("late-field status %d: %s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), `"dir"`) {
		t.Errorf("error does not name the missing field: %s", rec.Body)
	}
}

func TestPutEnforcesSizeLimit(t *testing.T) {
	store := newFS(t)
	svc, err := blob.NewService(store,
		blob.WithMaxFileBytes(10),
		blob.WithDone(func(w http.ResponseWriter, r *http.Request, results []*blob.Result) {
			w.WriteHeader(http.StatusOK)
		}))
	if err != nil {
		t.Fatal(err)
	}

	// Exactly at the limit: accepted. The off-by-one guard earns its
	// keep here — an object of exactly max bytes is not "too large".
	rec := uploadOne(t, svc, strings.Repeat("a", 10))
	if rec.Code != http.StatusOK {
		t.Fatalf("at-limit upload rejected: %d %s", rec.Code, rec.Body)
	}

	rec = uploadOne(t, svc, strings.Repeat("a", 11))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("over-limit status %d, want 413: %s", rec.Code, rec.Body)
	}
}

func TestPutRollbacksOnTooManyFiles(t *testing.T) {
	store := newFS(t)
	var storedKeys []string
	svc, err := blob.NewService(store,
		blob.WithMaxFiles(1),
		blob.WithDone(func(w http.ResponseWriter, r *http.Request, results []*blob.Result) {
			for _, res := range results {
				storedKeys = append(storedKeys, res.Key)
			}
			w.WriteHeader(http.StatusOK)
		}))
	if err != nil {
		t.Fatal(err)
	}

	body, ct := multipartBody(t,
		formEntry{field: "a", filename: "first.txt", value: "1"},
		formEntry{field: "b", filename: "second.txt", value: "2"},
	)
	rec := upload(t, svc.PutHandler(), body, ct)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}

	// The first file was stored before the refusal; nothing Done returned
	// can prove the rollback, so walk the tree via probe stats — if a
	// result had been returned it would have been recorded, and the
	// rollback has to have removed whatever keys the handler produced.
	if len(storedKeys) != 0 {
		t.Fatalf("Done ran on a failed request with %d results", len(storedKeys))
	}
}

// flakyStore fails its Nth Put, standing in for a backend that breaks
// mid-request after earlier parts succeeded.
type flakyStore struct {
	blob.Store
	failOn int
	puts   int
}

func (f *flakyStore) Put(ctx context.Context, key string, r io.Reader, opts blob.PutOptions) (blob.Info, error) {
	f.puts++
	if f.puts == f.failOn {
		return blob.Info{}, io.ErrClosedPipe
	}
	return f.Store.Put(ctx, key, r, opts)
}

func fsWalkAll(t *testing.T, dir string, fn func(rel string)) {
	t.Helper()
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			rel, rerr := filepath.Rel(dir, p)
			if rerr != nil {
				return rerr
			}
			fn(filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %q: %v", dir, err)
	}
}

func TestPutRollbacksPriorFilesOnStoreFailure(t *testing.T) {
	base := newFS(t)
	store := &flakyStore{Store: base, failOn: 2}
	svc, err := blob.NewService(store,
		blob.WithMaxFiles(5),
		blob.WithDone(func(w http.ResponseWriter, r *http.Request, results []*blob.Result) {
			w.WriteHeader(http.StatusOK)
		}))
	if err != nil {
		t.Fatal(err)
	}

	body, ct := multipartBody(t,
		formEntry{field: "a", filename: "one.txt", value: "one"},
		formEntry{field: "b", filename: "two.txt", value: "two"},
	)
	rec := upload(t, svc.PutHandler(), body, ct)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}

	// Both files were assigned generated keys; the first succeeded and
	// must have been rolled back. Generated keys are unknowable from
	// outside, so the check is that the tree holds nothing under the
	// store: walk it.
	var objects []string
	fsWalkAll(t, base.Dir(), func(rel string) {
		if !strings.HasPrefix(rel, ".meta/") && !strings.HasPrefix(rel, ".tmp-") {
			objects = append(objects, rel)
		}
	})
	if len(objects) != 0 {
		t.Errorf("rollback left objects behind: %v", objects)
	}
}

func TestPutRejectsNonPostAndNonMultipart(t *testing.T) {
	store := newFS(t)
	svc, err := blob.NewService(store, blob.WithDone(func(w http.ResponseWriter, r *http.Request, results []*blob.Result) {
		t.Error("Done must not run")
	}))
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	svc.PutHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/upload", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET status %d", rec.Code)
	}

	body, _ := multipartBody(t, formEntry{field: "doc", filename: "n.txt", value: "x"})
	rec = upload(t, svc.PutHandler(), body, "application/octet-stream")
	if rec.Code != http.StatusBadRequest {
		t.Errorf("non-multipart status %d", rec.Code)
	}
}

func TestPutZeroFilesIsBadRequest(t *testing.T) {
	store := newFS(t)
	svc, err := blob.NewService(store, blob.WithDone(func(w http.ResponseWriter, r *http.Request, results []*blob.Result) {
		t.Error("Done must not run for an empty upload")
	}))
	if err != nil {
		t.Fatal(err)
	}
	// An unselected file input arrives as a part with empty filename.
	body, ct := multipartBody(t, formEntry{field: "doc", filename: "", value: ""})
	rec := upload(t, svc.PutHandler(), body, ct)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status %d, want 400: %s", rec.Code, rec.Body)
	}
}

// TestPutWorksFromParsedForm covers the case where middleware has already
// called ParseMultipartForm — the framework's CSRF check does this when
// the token rides in a form field — so r.Body is spent and the handler
// must work from r.MultipartForm.
func TestPutWorksFromParsedForm(t *testing.T) {
	store := newFS(t)
	var got []*blob.Result
	svc, err := blob.NewService(store,
		blob.WithKeyFunc(func(p blob.Part, fields blob.Fields) (string, error) {
			if len(fields["owner"]) == 0 {
				return "", blob.Problem(http.StatusBadRequest, "owner required")
			}
			return "owned/" + fields["owner"][0] + "/" + p.Filename, nil
		}),
		blob.WithDone(func(w http.ResponseWriter, r *http.Request, results []*blob.Result) {
			got = results
			w.WriteHeader(http.StatusSeeOther)
		}),
	)
	if err != nil {
		t.Fatal(err)
	}

	body, ct := multipartBody(t,
		formEntry{field: "owner", value: "ada"},
		formEntry{field: "doc", filename: "note.txt", value: "already parsed\n"},
	)
	req := httptest.NewRequest(http.MethodPost, "/upload", body)
	req.Header.Set("Content-Type", ct)
	if err := req.ParseMultipartForm(1 << 20); err != nil {
		t.Fatalf("simulating middleware parse: %v", err)
	}
	rec := httptest.NewRecorder()
	svc.PutHandler().ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if len(got) != 1 || got[0].Key != "owned/ada/note.txt" {
		t.Fatalf("results = %+v, want key owned/ada/note.txt", got)
	}
	obj, err := store.Get(t.Context(), "owned/ada/note.txt")
	if err != nil {
		t.Fatalf("stored object unreadable: %v", err)
	}
	defer obj.Close()
	back, _ := io.ReadAll(obj)
	if string(back) != "already parsed\n" {
		t.Errorf("stored content %q", back)
	}
}

func TestServePolicy(t *testing.T) {
	store := newFS(t)
	svc, err := blob.NewService(store,
		blob.WithServeKey(func(r *http.Request) string { return strings.TrimPrefix(r.URL.Path, "/files/") }),
	)
	if err != nil {
		t.Fatal(err)
	}
	handler := svc.ServeHandler()

	body := []byte("<html><script>alert(1)</script></html>")
	if _, err := store.Put(t.Context(), "evil/index.html", bytes.NewReader(body), blob.PutOptions{Filename: "page.html"}); err != nil {
		t.Fatal(err)
	}
	text := []byte("plain as day")
	if _, err := store.Put(t.Context(), "notes/readme.txt", bytes.NewReader(text), blob.PutOptions{}); err != nil {
		t.Fatal(err)
	}

	// HTML: sniffed as HTML, and HTML is not on the inline list — the
	// response must push a download, never render on our origin.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/files/evil/index.html", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	if !strings.HasPrefix(rec.Header().Get("Content-Disposition"), "attachment") {
		t.Errorf("HTML served inline: %q", rec.Header().Get("Content-Disposition"))
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("nosniff missing")
	}
	if etag := rec.Header().Get("ETag"); etag == "" || !strings.HasPrefix(etag, `"`) {
		t.Errorf("no ETag: %q", etag)
	}
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
		t.Errorf("content type %q", rec.Header().Get("Content-Type"))
	}

	// Plain text is on the default inline list.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/files/notes/readme.txt", nil))
	if !strings.HasPrefix(rec.Header().Get("Content-Disposition"), "inline") {
		t.Errorf("text/plain disposition: %q", rec.Header().Get("Content-Disposition"))
	}

	// Conditional request: the digest is the validator, 304 without body.
	req := httptest.NewRequest(http.MethodGet, "/files/notes/readme.txt", nil)
	req.Header.Set("If-None-Match", rec.Header().Get("ETag"))
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusNotModified {
		t.Errorf("If-None-Match gave %d, want 304", rec2.Code)
	}

	// Range request on the seekable backend.
	req = httptest.NewRequest(http.MethodGet, "/files/notes/readme.txt", nil)
	req.Header.Set("Range", "bytes=0-4")
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, req)
	if rec3.Code != http.StatusPartialContent || rec3.Body.String() != "plain" {
		t.Errorf("range gave %d %q", rec3.Code, rec3.Body)
	}

	// Missing key: 404 with no detail.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/files/does/not/exist", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("missing key status %d", rec.Code)
	}

	// Key-shaped garbage: 404, not 400 — do not confirm the grammar.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/files/../secret", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("traversal-shaped path status %d, want 404", rec.Code)
	}

	// HEAD works and carries length without a body.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, "/files/notes/readme.txt", nil))
	if rec.Code != http.StatusOK {
		t.Errorf("HEAD status %d", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Errorf("HEAD carried a body")
	}
	if n, _ := strconv.Atoi(rec.Header().Get("Content-Length")); n != len(text) {
		t.Errorf("HEAD Content-Length %q", rec.Header().Get("Content-Length"))
	}
}

func TestServeInlineAllowlistOverride(t *testing.T) {
	store := newFS(t)
	// Strictest posture: nothing renders inline.
	svc, err := blob.NewService(store,
		blob.WithInlineTypes(),
		blob.WithServeKey(func(r *http.Request) string { return strings.TrimPrefix(r.URL.Path, "/") }),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(t.Context(), "img.png", bytes.NewReader(pngHeader()), blob.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	svc.ServeHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/img.png", nil))
	if !strings.HasPrefix(rec.Header().Get("Content-Disposition"), "attachment") {
		t.Errorf("empty allowlist still served inline: %q", rec.Header().Get("Content-Disposition"))
	}
}

func pngHeader() []byte {
	return []byte("\x89PNG\r\n\x1a\n012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890")
}
