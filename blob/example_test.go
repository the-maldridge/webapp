package blob_test

import (
	"context"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"os"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/the-maldridge/webapp/blob"
)

// Example wires the filesystem backend and the upload/serve handlers into
// a router. It is compiled, not run; the storage path is not real.
func Example() {
	store, err := blob.NewFS("/var/lib/myapp/blobs")
	if err != nil {
		log.Fatal(err)
	}
	defer store.Close()

	svc, err := blob.NewService(
		store,
		blob.WithKeyPrefix("uploads"),
		// A redirect after the upload, with the keys the service chose
		// available in the results.
		blob.WithDone(func(w http.ResponseWriter, r *http.Request, results []*blob.Result) {
			http.Redirect(w, r, "/library/"+results[0].Key, http.StatusSeeOther)
		}),
	)
	if err != nil {
		log.Fatal(err)
	}

	r := chi.NewRouter()
	// The upload route needs a body limit raised to the upload limit:
	// whatever middleware caps request bodies must not cap uploads
	// below what the service itself accepts.
	r.Post("/upload", svc.PutHandler().ServeHTTP)
	r.Get("/blobs/*", svc.ServeHandler().ServeHTTP)
}

// ExampleService_Presigner shows the capability check for backends that
// can mint their own URLs. The filesystem store cannot, and the point is
// that callers find that out by asking, not by assuming.
func ExampleService_Presigner() {
	dir, err := os.MkdirTemp("", "webapp-blob")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)

	store, err := blob.NewFS(dir)
	if err != nil {
		log.Fatal(err)
	}
	defer store.Close()

	svc, err := blob.NewService(store)
	if err != nil {
		log.Fatal(err)
	}
	_, ok := svc.Presigner()
	fmt.Println(ok)
	// Output:
	// false
}

// Example_keyFunc shows the two decisions an application makes about
// keys: what they look like, and when to refuse. Returning a Problem
// from a KeyFunc answers the request with its status instead of storing
// anything.
func Example_keyFunc() {
	var kf blob.KeyFunc = func(p blob.Part, fields blob.Fields) (string, error) {
		owner := ""
		if vs := fields["owner"]; len(vs) > 0 {
			owner = vs[0]
		}
		if owner == "" {
			return "", blob.Problem(http.StatusBadRequest, "upload requires an owner field")
		}
		return "docs/" + owner + "/" + p.Filename, nil
	}
	var _ = kf
}

// ExampleValidateKey shows the grammar check for keys an application
// chooses itself.
func ExampleValidateKey() {
	fmt.Println(blob.ValidateKey("docs/2026/report.pdf") == nil)
	fmt.Println(blob.ValidateKey("../etc/passwd") == nil)
	// Output:
	// true
	// false
}

// A store can be used directly, without the HTTP layer, from any code
// that has bytes to keep.
func ExampleStore() {
	store, err := blob.NewFS("/var/lib/myapp/blobs")
	if err != nil {
		log.Fatal(err)
	}
	defer store.Close()

	info, err := store.Put(context.Background(), "reports/latest.txt",
		strings.NewReader("quarterly"),
		blob.PutOptions{ContentType: "text/plain"})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(info.Key, info.Size, info.ContentType)

	meta, err := store.Stat(context.Background(), "reports/latest.txt")
	if err != nil {
		log.Fatal(err)
	}
	if meta.Size != info.Size {
		slog.Error("store size disagrees with itself")
	}
}
