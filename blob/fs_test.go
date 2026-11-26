package blob_test

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/the-maldridge/webapp/blob"
	"github.com/the-maldridge/webapp/blob/blobtest"
)

func newFS(t *testing.T) *blob.FS {
	t.Helper()
	f, err := blob.NewFS(t.TempDir())
	if err != nil {
		t.Fatalf("NewFS: %v", err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func TestFSContract(t *testing.T) {
	blobtest.RunStoreContract(t, "fs", newFS(t))
}

func TestNewFSCreatesMissingDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "store")
	f, err := blob.NewFS(dir)
	if err != nil {
		t.Fatalf("NewFS on missing directory: %v", err)
	}
	defer f.Close()
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("directory not created: %v", err)
	}
}

func TestFSTreeLayout(t *testing.T) {
	f := newFS(t)
	dir := f.Dir()

	const key = "reports/2026/q1.pdf"
	if _, err := f.Put(t.Context(), key, bytes.NewReader([]byte("body")), blob.PutOptions{Filename: "Q1 Report.pdf"}); err != nil {
		t.Fatalf("Put: %v", err)
	}

	// The object is an ordinary file at its key, so the tree stays
	// inspectable by tools that know nothing about this package.
	body, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(key)))
	if err != nil || string(body) != "body" {
		t.Errorf("object not at <root>/<key>: %v %q", err, body)
	}
	// Metadata is confined to the .meta subtree.
	meta, err := os.ReadFile(filepath.Join(dir, ".meta", filepath.FromSlash(key)+".json"))
	if err != nil {
		t.Fatalf("sidecar missing: %v", err)
	}
	if !strings.Contains(string(meta), "Q1 Report.pdf") {
		t.Errorf("sidecar lacks the filename: %s", meta)
	}
}

func TestFSTmpFilesDoNotLinger(t *testing.T) {
	f := newFS(t)
	dir := f.Dir()

	// A Put whose stream fails mid-write must remove its temporary file:
	// deferred cleanup is the whole sweep story, and a leaked tmp per
	// failed upload is a slow disk-exhaustion on its own.
	_, err := f.Put(t.Context(), "keep/fail.bin", &failReader{left: 1000, data: bytes.Repeat([]byte("z"), 2000)}, blob.PutOptions{})
	if err == nil {
		t.Fatal("expected Put failure")
	}
	var tmps []string
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasPrefix(d.Name(), ".tmp-") {
			tmps = append(tmps, p)
		}
		return nil
	})
	if len(tmps) != 0 {
		t.Errorf("temporary files left behind: %v", tmps)
	}
}

type failReader struct {
	left int
	data []byte
}

func (e *failReader) Read(p []byte) (int, error) {
	if e.left <= 0 {
		return 0, errors.New("boom")
	}
	n := min(e.left, len(p))
	e.left -= n
	copy(p, e.data[:n])
	return n, nil
}

func TestFSExternallyPlacedFileServesWithoutMetadata(t *testing.T) {
	f := newFS(t)
	dir := f.Dir()

	// Someone drops a file into the tree with an ordinary cp: the object
	// is still there, so it must be readable and deletable, just with no
	// type claim to trust.
	if err := os.MkdirAll(filepath.Join(dir, "dropped"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "dropped", "stray.bin"), []byte("some bytes"), 0o644); err != nil {
		t.Fatal(err)
	}

	obj, err := f.Get(t.Context(), "dropped/stray.bin")
	if err != nil {
		t.Fatalf("Get on sidecar-less file: %v", err)
	}
	defer obj.Close()
	if obj.ContentType != "" {
		t.Errorf("no sidecar must not produce a type claim, got %q", obj.ContentType)
	}
	if obj.Size != 10 {
		t.Errorf("size from file stat wrong: %d", obj.Size)
	}
	if obj.SHA256 != "" {
		t.Errorf("no sidecar must not produce a digest, got %q", obj.SHA256)
	}
	if err := f.Delete(t.Context(), "dropped/stray.bin"); err != nil {
		t.Errorf("Delete on sidecar-less file: %v", err)
	}
}

func TestFSSymlinkDoesNotEscapeRoot(t *testing.T) {
	f := newFS(t)
	dir := f.Dir()

	secret := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(secret, []byte("not yours"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Place the symlink inside the tree by hand (the package never
	// creates one); key grammar blocks nothing here because "outside" is
	// a legal key — the braces are os.Root refusing to follow it.
	if err := os.Symlink(secret, filepath.Join(dir, "outside")); err != nil {
		t.Fatal(err)
	}

	_, err := f.Get(t.Context(), "outside")
	if err == nil {
		t.Fatal("read through a symlink escaped the root")
	}
	_, err = f.Stat(t.Context(), "outside")
	if err == nil {
		t.Fatal("stat through a symlink escaped the root")
	}
}
