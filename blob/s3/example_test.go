package s3_test

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/the-maldridge/webapp/blob"
	"github.com/the-maldridge/webapp/blob/s3"
)

// Example shows the environment-driven wiring an application main would
// do: build the store, hand it to the service, and hand the service's
// handlers to the router. It is compiled, not run; nothing talks to a
// bucket at construction.
func Example() {
	store, err := s3.NewFromEnv("WEBAPP_")
	if err != nil {
		log.Fatal(err)
	}

	svc, err := blob.NewService(
		store,
		blob.WithKeyPrefix("uploads"),
		blob.WithMaxFileBytes(200<<20),
	)
	if err != nil {
		log.Fatal(err)
	}

	// The handlers take the router exactly like the filesystem-backed
	// service's do; see the blob package examples.
	putHandler := svc.PutHandler()
	serveHandler := svc.ServeHandler()
	_, _ = putHandler, serveHandler

	// The bucket can hand out its own time-limited URLs, which is the
	// reason to pick this backend for large media at all.
	presigner, ok := svc.Presigner()
	if !ok {
		log.Fatal("the S3 backend always presigns")
	}
	link, expires, err := presigner.PresignGET(context.Background(), "uploads/video", 10*time.Minute)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(link, expires)
}
