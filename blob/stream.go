package blob

import (
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"net/http"
)

// sniffLen is the byte count http.DetectContentType is documented to use
// and to need for its full table; reading more would not change any
// answer, and reading less makes type detection depend on how the network
// chunked the stream.
const sniffLen = 512

// tracker wraps the byte stream of a Put and derives, in one pass, the
// three facts the backends record identically: the digest, the size, and
// the sniffed content type.
//
// It lives in the core rather than in each backend because cross-backend
// agreement is the whole point: the same bytes stored through the
// filesystem and the object store must produce the same SHA256 and the
// same ContentType, and the contract suite asserts exactly that. Two
// implementations would drift in their head-buffering the first time
// either grew a multipart path.
//
// The digest is of the stored bytes as they passed through, computed
// before any backend transformation — the object store's own checksums
// cover its view of the wire, which is a different number nobody asked
// for.
type tracker struct {
	r      io.Reader
	h      hash.Hash
	head   []byte
	size   int64
	preset string
}

func newTracker(r io.Reader, preset string) *tracker {
	return &tracker{r: r, h: sha256.New(), preset: preset}
}

func (t *tracker) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if n > 0 {
		// sha256's Write never returns an error, per its documentation;
		// ignoring it here is the documented case, not a discarded one.
		t.h.Write(p[:n])
		t.size += int64(n)
		if t.preset == "" && len(t.head) < sniffLen {
			take := min(n, sniffLen-len(t.head))
			t.head = append(t.head, p[:take]...)
		}
	}
	return n, err
}

// finish returns the derived metadata. Call it only after the stream has
// reached io.EOF; a digest of a partial read is worse than no digest
// because it looks like an answer.
func (t *tracker) finish(key string) Info {
	ctype := t.preset
	if ctype == "" {
		ctype = http.DetectContentType(t.head)
	}
	return Info{
		Key:         key,
		Size:        t.size,
		SHA256:      hex.EncodeToString(t.h.Sum(nil)),
		ContentType: ctype,
	}
}

// limited reports over-limit reads as ErrTooLarge at the byte that
// crosses the line, which aborts the backend's write mid-Put.
//
// Failing early matters more than failing clean: an io.LimitReader would
// end the stream with EOF at the cap, and a backend that cannot tell
// "exactly the limit" from "truncated at the limit" would store the
// truncated object as if it were complete. A read error stops every
// backend's write path, and the error survives the backend wrapping for
// errors.Is, so the handler can answer 413 for the right reason.
type limited struct {
	r   io.Reader
	n   int64 // bytes passed through so far
	max int64
}

// newLimited wraps r so that reading past max bytes yields ErrTooLarge,
// while a stream of exactly max bytes reads through untouched.
//
// Detection is "a byte past the cap was actually observed", not "the
// reader is exhausted at the budget", because the two disagree exactly
// when the source reports its final bytes and io.EOF in one Read call —
// a budget-exhaustion check would declare an object of max+1 bytes
// complete and store the truncation. The byte past the line is copied
// (io.Copy writes it and then fails with the error); a failed Put's
// backend discards those bytes anyway.
func newLimited(r io.Reader, max int64) *limited {
	return &limited{r: r, max: max}
}

func (l *limited) Read(p []byte) (int, error) {
	if l.n > l.max {
		return 0, ErrTooLarge
	}
	if room := l.max + 1 - l.n; int64(len(p)) > room {
		p = p[:room]
	}
	n, err := l.r.Read(p)
	l.n += int64(n)
	if l.n > l.max {
		return n, ErrTooLarge
	}
	return n, err
}
