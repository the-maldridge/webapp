package blob

import (
	"context"
	"io"
	"time"
)

// Store is the storage contract every backend satisfies.
//
// The shape is streaming on both sides on purpose. Uploads arrive as a
// reader that must not be buffered whole — the point of the package is
// that a three-hundred-megabyte video does not become three hundred
// megabytes of process memory — and reads hand back a reader the serve
// path streams through, so the same code works at four kilobytes and at
// four gigabytes.
//
// Get hands back metadata and bytes together (an Object) because every
// serve decision — content type, disposition, validator — is derived from
// that metadata, and an interface that returns them separately lets a
// caller stream the body having skipped the part that decides whether it
// is safe to render.
//
// Keys are the caller's, validated rather than generated: see ValidateKey.
// Put with an empty key generates one and returns it; every other method
// requires a well-formed key. A missing key is reported as fs.ErrNotExist
// from Get, Stat, and Delete, so one errors.Is check works across every
// backend.
//
// Put overwrites whatever was at the key, and a Put that fails — size
// limit, backend error, canceled context — leaves nothing at the key:
// either the previous object is intact or the key is absent. Backends
// achieve this by writing under a temporary name and moving it into place
// on success; the contract is that callers never observe a half-written
// object through Get, Stat, or List.
type Store interface {
	// Put writes the whole of r under key and returns the stored object's
	// metadata, with SHA256, Size, and ContentType derived from the bytes
	// rather than from opts. An empty key gets a generated one.
	Put(ctx context.Context, key string, r io.Reader, opts PutOptions) (Info, error)

	// Get opens the object at key for reading. The returned Object must be
	// closed.
	Get(ctx context.Context, key string) (*Object, error)

	// Stat returns the object's metadata without opening the body.
	Stat(ctx context.Context, key string) (Info, error)

	// Delete removes the object. Deleting a missing key reports
	// fs.ErrNotExist.
	Delete(ctx context.Context, key string) error
}

// Presigner is the optional capability of backends that can hand out a
// URL which carries its own authority, bypassing the application's
// middleware entirely. It exists for one use case and is honest that it
// only serves that one: a video-sized artifact whose playback must not
// stream through the application's NIC.
//
// PresignGET mints a download link. The URL is a bearer credential for
// the object — whoever holds it reads the bytes, whatever the application
// would have decided — so its lifetime is the entire access control, and
// callers are expected to mint short ones. A store without the capability
// returns ErrNotSupported, and callers discover that by assertion:
//
//	if p, ok := store.(blob.Presigner); ok {
//	    url, err := p.PresignGET(ctx, key, 10*time.Minute)
//	}
//
// PresignPUT mints an upload link. It is deliberately the weaker promise:
// a presigned PUT cannot enforce a size cap — the object store accepts any
// length the client declares — so the uploaded size is unknown until
// afterwards, and a cap enforced later is cleanup, not prevention. It is
// offered for the large-video case that motivated the interface;
// applications that need hard caps before the fact must go through the
// PutHandler, which enforces one mid-stream.
type Presigner interface {
	// PresignGET returns a URL that GETs key until expires.
	PresignGET(ctx context.Context, key string, expiry time.Duration) (url string, expires time.Time, err error)

	// PresignPUT returns a URL that writes to key until expires. See the
	// interface doc for the size-cap caveat.
	PresignPUT(ctx context.Context, key string, expiry time.Duration) (url string, expires time.Time, err error)
}
