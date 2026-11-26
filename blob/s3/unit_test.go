package s3

import (
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/the-maldridge/webapp/blob"
)

func TestNewValidation(t *testing.T) {
	if _, err := New("", "bucket"); err == nil {
		t.Fatal("New with empty endpoint succeeded")
	}
	if _, err := New("minio:9000", ""); err == nil {
		t.Fatal("New with empty bucket succeeded")
	}
	if _, err := New("minio:9000", "bucket", WithBucketPrefix("../escape")); err == nil {
		t.Fatal("traversal prefix accepted")
	}
	if _, err := New("minio:9000", "bucket", WithBucketPrefix("app/uploads")); err != nil {
		t.Fatalf("legal prefix rejected: %v", err)
	}
	if _, err := New("minio:9000", "bucket", WithStaticCredentials("id", "")); err == nil {
		t.Fatal("half credentials accepted")
	}
	if _, err := New("minio:9000", "bucket", WithSessionToken("tok")); err == nil {
		t.Fatal("session token without static credentials accepted")
	}
	if _, err := New("minio:9000", "bucket", WithLogger(nil)); err == nil {
		t.Fatal("nil logger accepted")
	}
}

func TestPrefixReachesInvalidKeyErrors(t *testing.T) {
	// The prefix check wraps ErrKeyInvalid so callers branching on the
	// blob error still work when it was the prefix that was wrong.
	_, err := New("minio:9000", "bucket", WithBucketPrefix("bad prefix!"))
	if !errors.Is(err, blob.ErrKeyInvalid) {
		t.Fatalf("bad prefix error = %v, want blob.ErrKeyInvalid", err)
	}
}

func TestNewFromEnv(t *testing.T) {
	t.Setenv("UNIT_BLOB_ENDPOINT", "minio:9000")
	t.Setenv("UNIT_BLOB_BUCKET", "files")
	t.Setenv("UNIT_BLOB_SECURE", "false")
	t.Setenv("UNIT_BLOB_ACCESS_KEY", "key")
	t.Setenv("UNIT_BLOB_SECRET_KEY", "secret")

	store, err := NewFromEnv("UNIT_")
	if err != nil {
		t.Fatalf("NewFromEnv: %v", err)
	}
	if store.prefix != "" {
		t.Fatalf("prefix = %q, want empty", store.prefix)
	}

	t.Setenv("UNIT_BLOB_ENDPOINT", "")
	if _, err := NewFromEnv("UNIT_"); err == nil || !strings.Contains(err.Error(), "UNIT_BLOB_ENDPOINT") {
		t.Fatalf("missing endpoint error = %v, want one naming UNIT_BLOB_ENDPOINT", err)
	}

	t.Setenv("UNIT_BLOB_ENDPOINT", "minio:9000")
	t.Setenv("UNIT_BLOB_ACCESS_KEY", "key")
	t.Setenv("UNIT_BLOB_SECRET_KEY", "")
	if _, err := NewFromEnv("UNIT_"); err == nil {
		t.Fatal("half credentials from environment accepted")
	}

	t.Setenv("UNIT_BLOB_SECRET_KEY", "secret")
	t.Setenv("UNIT_BLOB_SECURE", "sideways")
	if _, err := NewFromEnv("UNIT_"); err == nil {
		t.Fatal("unparseable SECURE accepted")
	}
}

func TestObjectMapping(t *testing.T) {
	tests := []struct {
		prefix string
		key    string
		want   string
	}{
		{"", "docs/a", "docs/a"},
		{"app", "docs/a", "app/docs/a"},
		{"a/b", "c", "a/b/c"},
	}
	for _, tc := range tests {
		s := &Store{prefix: tc.prefix}
		if got := s.object(tc.key); got != tc.want {
			t.Errorf("prefix %q key %q -> %q, want %q", tc.prefix, tc.key, got, tc.want)
		}
	}
}

func TestMetaGet(t *testing.T) {
	// Servers canonicalize header names differently; both the exact key
	// and any case variant must find the value.
	meta := map[string]string{"Sha256": "abc", "Declared-Type": "text/plain"}
	if got := metaGet(meta, metaSHA256); got != "abc" {
		t.Errorf("metaGet(sha256) = %q, want abc", got)
	}
	if got := metaGet(meta, "declared-type"); got != "text/plain" {
		t.Errorf("metaGet(declared-type) = %q", got)
	}
	if got := metaGet(meta, "filename"); got != "" {
		t.Errorf("metaGet(missing) = %q, want empty", got)
	}
}

func TestDecodeFilename(t *testing.T) {
	for _, name := range []string{"résumé.pdf", "a b%c.txt", "emoji-📄.bin", `weird"<>|name`} {
		if got := decodeFilename(url.PathEscape(name)); got != name {
			t.Errorf("round trip of %q produced %q", name, got)
		}
	}
	// Undecodable values from foreign writers survive verbatim.
	if got := decodeFilename("%zz"); got != "%zz" {
		t.Errorf("undecodable value = %q, want verbatim", got)
	}
}
