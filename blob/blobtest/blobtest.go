// Package blobtest runs the blob.Store contract against a backend.
//
// It exists for the same reason themetest exists: a promise made to
// applications ("both backends behave the same") is worth nothing until
// something checks both backends against the same list of behaviors, and
// the checks have to be reachable from inside the backend's own test
// suite — the object-store backend lives in a module of its own, so
// a contract buried in the core's internal tests could not run there at
// all.
//
// The behaviors asserted are the ones applications actually rely on
// across backends: derived metadata (digest, size, sniffed type) agrees
// with the bytes; missing keys report fs.ErrNotExist; malformed keys
// report ErrKeyInvalid; a failed Put preserves what was there; metadata
// round-trips. Cross-backend *equality* of the derived values is checked
// structurally: both backends run the same tracker over the same stream,
// and this suite checks they reported what independent computation says
// the bytes should produce.
package blobtest

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"testing"

	"github.com/the-maldridge/webapp/blob"
)

// pngMagic is the shortest input that reliably sniffs as image/png; the
// suite uses it to prove sniffing beats the declared type.
var pngMagic = []byte("\x89PNG\r\n\x1a\n" + "012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890")

// RunStoreContract runs every contract rule against store. Keys used by
// the suite live under "blobtest/<rule>/" so a shared store can host the
// suite repeatedly without collisions.
func RunStoreContract(t *testing.T, name string, store blob.Store) {
	t.Helper()
	rules := []struct {
		name string
		fn   func(*testing.T, blob.Store)
	}{
		{"roundtrip", testRoundtrip},
		{"sniff-beats-declared", testSniffBeatsDeclared},
		{"pinned-type", testPinnedType},
		{"metadata-roundtrip", testMetadataRoundtrip},
		{"generated-key", testGeneratedKey},
		{"invalid-keys-rejected", testInvalidKeysRejected},
		{"missing-is-not-exist", testMissingIsNotExist},
		{"overwrite-replaces", testOverwriteReplaces},
		{"failed-put-preserves-old", testFailedPutPreservesOld},
		{"large-stream", testLargeStream},
		{"concurrent-puts", testConcurrentPuts},
		{"seekable-ranges", testSeekableRanges},
	}
	for _, r := range rules {
		t.Run(name+"/"+r.name, func(t *testing.T) { r.fn(t, store) })
	}
}

func key(rule, tail string) string { return "blobtest/" + rule + "/" + tail }

func put(t *testing.T, s blob.Store, k string, body []byte, opts blob.PutOptions) blob.Info {
	t.Helper()
	info, err := s.Put(t.Context(), k, bytes.NewReader(body), opts)
	if err != nil {
		t.Fatalf("Put(%q): %v", k, err)
	}
	return info
}

func getBody(t *testing.T, s blob.Store, k string) ([]byte, blob.Info) {
	t.Helper()
	obj, err := s.Get(t.Context(), k)
	if err != nil {
		t.Fatalf("Get(%q): %v", k, err)
	}
	defer obj.Close()
	body, err := io.ReadAll(obj)
	if err != nil {
		t.Fatalf("reading %q: %v", k, err)
	}
	return body, obj.Info
}

func testRoundtrip(t *testing.T, s blob.Store) {
	body := []byte("hello blob contract\n")
	sum := sha256.Sum256(body)
	k := key("roundtrip", "a.txt")

	info := put(t, s, k, body, blob.PutOptions{})
	if got := hex.EncodeToString(sum[:]); info.SHA256 != got {
		t.Errorf("Put returned SHA256 %q, want %q", info.SHA256, got)
	}
	if info.Size != int64(len(body)) {
		t.Errorf("Put returned Size %d, want %d", info.Size, len(body))
	}
	if info.ContentType != "text/plain; charset=utf-8" {
		t.Errorf("Put sniffed %q, want text/plain; charset=utf-8", info.ContentType)
	}
	if info.Key != k {
		t.Errorf("Put returned Key %q, want %q", info.Key, k)
	}

	gotBody, gotInfo := getBody(t, s, k)
	if !bytes.Equal(gotBody, body) {
		t.Errorf("Get returned %d bytes, want the original", len(gotBody))
	}
	if gotInfo.SHA256 != info.SHA256 || gotInfo.Size != info.Size || gotInfo.ContentType != info.ContentType {
		t.Errorf("Get Info disagrees with Put Info: %+v vs %+v", gotInfo, info)
	}
	st, err := s.Stat(t.Context(), k)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if st.SHA256 != info.SHA256 || st.Size != info.Size {
		t.Errorf("Stat disagrees with Put: %+v vs %+v", st, info)
	}
}

func testSniffBeatsDeclared(t *testing.T, s blob.Store) {
	k := key("sniff", "labeled.txt")
	info := put(t, s, k, pngMagic, blob.PutOptions{DeclaredType: "text/plain"})
	if info.ContentType != "image/png" {
		t.Errorf("sniffed type %q: the declared type must not win over the bytes", info.ContentType)
	}
	if info.DeclaredType != "text/plain" {
		t.Errorf("DeclaredType %q not preserved as evidence", info.DeclaredType)
	}
}

func testPinnedType(t *testing.T, s blob.Store) {
	k := key("pinned", "pin.bin")
	const pinned = "application/x-tasks-export"
	info := put(t, s, k, pngMagic, blob.PutOptions{ContentType: pinned})
	if info.ContentType != pinned {
		t.Errorf("pinned ContentType became %q", info.ContentType)
	}
}

func testMetadataRoundtrip(t *testing.T, s blob.Store) {
	k := key("metadata", "m.bin")
	put(t, s, k, []byte("body"), blob.PutOptions{Filename: "Quartalsbericht Q1.pdf", DeclaredType: "application/pdf"})
	_, info := getBody(t, s, k)
	if info.Filename != "Quartalsbericht Q1.pdf" {
		t.Errorf("Filename %q did not round-trip", info.Filename)
	}
	if info.DeclaredType != "application/pdf" {
		t.Errorf("DeclaredType %q did not round-trip", info.DeclaredType)
	}
}

func testGeneratedKey(t *testing.T, s blob.Store) {
	info := put(t, s, "", []byte("generated"), blob.PutOptions{})
	if info.Key == "" {
		t.Fatal("Put(\"\") returned an empty key")
	}
	if err := blob.ValidateKey(info.Key); err != nil {
		t.Fatalf("generated key %q rejected by ValidateKey: %v", info.Key, err)
	}
	if _, err := s.Stat(t.Context(), info.Key); err != nil {
		t.Fatalf("generated key not retrievable: %v", err)
	}
	other := put(t, s, "", []byte("other"), blob.PutOptions{})
	if other.Key == info.Key {
		t.Fatal("two generated keys collided")
	}
}

func testInvalidKeysRejected(t *testing.T, s blob.Store) {
	bad := []string{
		"", "..", ".", "a/../b", "/abs", "back\\slash", "ctrl\x01", "with space",
		".meta/x", "..", "trailing/", "double//seg", "200bytes:" + string(bytes.Repeat([]byte("x"), 129)),
	}
	for _, k := range bad {
		// Put("") is contractually a generated key, not an error, so the
		// table checks Put only on keys the caller meant literally;
		// empty-key behavior belongs to testGeneratedKey, and the read
		// side rejects empty on all three.
		if k != "" {
			if _, err := s.Put(t.Context(), k, bytes.NewReader([]byte("x")), blob.PutOptions{}); !errors.Is(err, blob.ErrKeyInvalid) {
				t.Errorf("Put(%q): got %v, want ErrKeyInvalid", k, err)
			}
		}
		if _, err := s.Get(t.Context(), k); !errors.Is(err, blob.ErrKeyInvalid) {
			t.Errorf("Get(%q): got %v, want ErrKeyInvalid", k, err)
		}
		if _, err := s.Stat(t.Context(), k); !errors.Is(err, blob.ErrKeyInvalid) {
			t.Errorf("Stat(%q): got %v, want ErrKeyInvalid", k, err)
		}
		if err := s.Delete(t.Context(), k); !errors.Is(err, blob.ErrKeyInvalid) {
			t.Errorf("Delete(%q): got %v, want ErrKeyInvalid", k, err)
		}
	}
}

func testMissingIsNotExist(t *testing.T, s blob.Store) {
	k := key("missing", "nope")
	if _, err := s.Get(t.Context(), k); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Get: got %v, want fs.ErrNotExist", err)
	}
	if _, err := s.Stat(t.Context(), k); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Stat: got %v, want fs.ErrNotExist", err)
	}
	if err := s.Delete(t.Context(), k); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Delete: got %v, want fs.ErrNotExist", err)
	}
}

func testOverwriteReplaces(t *testing.T, s blob.Store) {
	k := key("overwrite", "o.bin")
	put(t, s, k, []byte("first"), blob.PutOptions{Filename: "first.txt"})
	put(t, s, k, []byte("second"), blob.PutOptions{Filename: "second.txt"})
	body, info := getBody(t, s, k)
	if string(body) != "second" {
		t.Errorf("after overwrite body is %q", body)
	}
	if info.Filename != "second.txt" {
		t.Errorf("after overwrite metadata is stale: %q", info.Filename)
	}
}

// errReader fails after n bytes, standing in for a disk-full write, an
// aborted upload, or a stream error mid-Put.
type errReader struct {
	left int
	data []byte
}

func (e *errReader) Read(p []byte) (int, error) {
	if e.left <= 0 {
		return 0, errors.New("boom: stream failed mid-Put")
	}
	n := min(e.left, len(p))
	e.left -= n
	copy(p, e.data[:n])
	return n, nil
}

func testFailedPutPreservesOld(t *testing.T, s blob.Store) {
	k := key("failed-put", "keep.bin")
	old := put(t, s, k, []byte("the intact original"), blob.PutOptions{})

	_, err := s.Put(t.Context(), k, &errReader{left: 3000, data: bytes.Repeat([]byte("z"), 4000)}, blob.PutOptions{})
	if err == nil {
		t.Fatal("Put with a failing reader returned success")
	}

	body, info := getBody(t, s, k)
	if string(body) != "the intact original" {
		t.Errorf("failed Put destroyed or replaced the object: %q", body)
	}
	if info.SHA256 != old.SHA256 {
		t.Errorf("failed Put replaced metadata too")
	}
}

func testLargeStream(t *testing.T, s blob.Store) {
	const size = 8 << 20
	body := make([]byte, size)
	if _, err := rand.Read(body); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	k := key("large", "eight-mib.bin")

	info := put(t, s, k, body, blob.PutOptions{})
	if info.Size != size {
		t.Errorf("Size %d, want %d", info.Size, size)
	}
	if got := hex.EncodeToString(sum[:]); info.SHA256 != got {
		t.Errorf("SHA256 of large stream %q, want %q", info.SHA256, got)
	}
	gotBody, _ := getBody(t, s, k)
	if !bytes.Equal(gotBody, body) {
		t.Errorf("large body did not round-trip: %d bytes back", len(gotBody))
	}
}

func testConcurrentPuts(t *testing.T, s blob.Store) {
	const n = 8
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func(i int) {
			k := key("concurrent", fmt.Sprintf("obj-%02d", i))
			body := bytes.Repeat([]byte{byte('A' + i)}, 1024*(i+1))
			if _, err := s.Put(t.Context(), k, bytes.NewReader(body), blob.PutOptions{}); err != nil {
				errs <- fmt.Errorf("put %d: %w", i, err)
				return
			}
			obj, err := s.Get(t.Context(), k)
			if err != nil {
				errs <- fmt.Errorf("get %d: %w", i, err)
				return
			}
			defer obj.Close()
			got, err := io.ReadAll(obj)
			if err != nil || !bytes.Equal(got, body) {
				errs <- fmt.Errorf("read %d mismatch", i)
				return
			}
			errs <- nil
		}(i)
	}
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}

func testSeekableRanges(t *testing.T, s blob.Store) {
	body := []byte("0123456789abcdefghij")
	k := key("seek", "seekable.txt")
	put(t, s, k, body, blob.PutOptions{})

	obj, err := s.Get(t.Context(), k)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	defer obj.Close()
	seeker, ok := obj.ReadCloser.(io.ReadSeeker)
	if !ok {
		t.Skip("backend returns non-seekable objects; ServeHandler handles that case")
	}
	if _, err := seeker.Seek(5, io.SeekStart); err != nil {
		t.Fatalf("Seek: %v", err)
	}
	got, err := io.ReadAll(obj)
	if err != nil {
		t.Fatalf("Read after Seek: %v", err)
	}
	if string(got) != string(body[5:]) {
		t.Errorf("read after Seek(5) = %q, want %q", got, body[5:])
	}
}
