package s3_test

import (
	"fmt"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/the-maldridge/webapp/blob"
	"github.com/the-maldridge/webapp/blob/blobtest"
	"github.com/the-maldridge/webapp/blob/s3"
)

// TestS3Contract runs the shared store contract against a live bucket.
// It needs a real one, so it stays behind an environment and skips
// otherwise; a fake S3 server that agrees with the real protocol on
// metadata canonicalization, multipart, and presigning would be a larger
// test than the backend.
//
// Point it at a MinIO (or S3-compatible) deployment with:
//
//	BLOB_S3_TEST_ENDPOINT=minio:9000 BLOB_S3_TEST_BUCKET=blobs
//	BLOB_S3_TEST_ACCESS_KEY=... BLOB_S3_TEST_SECRET_KEY=...
//	BLOB_S3_TEST_SECURE=false
//
// Each run works under its own generated prefix, so repeated runs do not
// collide with each other; the objects it leaves behind are for the
// bucket's lifecycle rule to reclaim.
func TestS3Contract(t *testing.T) {
	endpoint := os.Getenv("BLOB_S3_TEST_ENDPOINT")
	if endpoint == "" {
		t.Skip("BLOB_S3_TEST_ENDPOINT not set; skipping the live object-store contract")
	}
	bucket := os.Getenv("BLOB_S3_TEST_BUCKET")
	if bucket == "" {
		t.Fatal("BLOB_S3_TEST_BUCKET is required when BLOB_S3_TEST_ENDPOINT is set")
	}

	var opts []s3.Option
	accessKey := os.Getenv("BLOB_S3_TEST_ACCESS_KEY")
	secretKey := os.Getenv("BLOB_S3_TEST_SECRET_KEY")
	if accessKey != "" || secretKey != "" {
		opts = append(opts, s3.WithStaticCredentials(accessKey, secretKey))
	}
	if v := os.Getenv("BLOB_S3_TEST_SECURE"); v == "false" {
		opts = append(opts, s3.WithSecure(false))
	}
	if region := os.Getenv("BLOB_S3_TEST_REGION"); region != "" {
		opts = append(opts, s3.WithRegion(region))
	}
	opts = append(opts,
		s3.WithBucketPrefix(fmt.Sprintf("blobtest-%d", time.Now().UnixNano())),
		s3.WithLogger(slog.New(slog.NewTextHandler(os.Stderr, nil))),
	)

	store, err := s3.New(endpoint, bucket, opts...)
	if err != nil {
		t.Fatalf("s3.New: %v", err)
	}
	blobtest.RunStoreContract(t, "s3", store)
}

// TestServiceOverS3 is compile-scope proof that a Store drops into the
// service with no adapter, including its presigner capability.
func TestServiceOverS3(t *testing.T) {
	store, err := s3.New("minio:9000", "blobs")
	if err != nil {
		t.Fatal(err)
	}
	svc, err := blob.NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := svc.Presigner(); !ok {
		t.Fatal("service over an S3 store should expose a presigner")
	}
}
