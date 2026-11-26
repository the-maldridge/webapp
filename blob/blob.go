package blob

import (
	"errors"
	"io"
	"time"
)

// Info describes one stored object: what it is, how big it is, and how it
// must be served.
//
// The fields split deliberately into what the package derives and what the
// caller supplied. SHA256, Size, and ContentType are computed by the Store
// on the way in and are the only values ServeHandler trusts: they describe
// the bytes as stored, not the bytes as claimed. Filename and DeclaredType
// are the browser's story, kept for display and debugging, and never used
// to address a path or to decide how a body renders.
type Info struct {
	// Key addresses the object within its store. It is validated on every
	// operation and is the same string the caller passed to Put, or the
	// generated one Put returned when the caller passed nothing.
	Key string

	// Size is the number of stored bytes.
	Size int64

	// SHA256 is the hex-encoded SHA-256 digest of the object's contents,
	// computed while streaming them in. It doubles as the validator for
	// conditional requests.
	SHA256 string

	// Filename is the original upload name, metadata only. It never
	// influences a storage path.
	Filename string

	// ContentType is the media type derived from the stored bytes by
	// content sniffing, or the type pinned by PutOptions.ContentType.
	// This is the type ServeHandler sends.
	ContentType string

	// DeclaredType is the media type the uploader claimed, kept beside the
	// sniffed one as evidence. Nothing serving a decision reads it.
	DeclaredType string

	// Modified is when the object was last written.
	Modified time.Time
}

// Object is a stored object opened for reading: the bytes and the truth
// about them as one value, so a handler never has to have remembered to
// ask for the metadata separately.
//
// Callers must Close it. When the Store can seek within the object — the
// filesystem backend always can — ReadCloser also implements io.Seeker,
// which is what lets the serve path hand it to http.ServeContent and get
// Range requests from the standard library.
type Object struct {
	Info
	io.ReadCloser
}

// PutOptions carries the metadata Put records along with the bytes.
type PutOptions struct {
	// Filename is the original name of the upload, for display. It is
	// stored as an opaque string and never interpreted as a path.
	Filename string

	// DeclaredType is the media type the uploader claimed.
	DeclaredType string

	// ContentType pins the served media type and skips sniffing. Callers
	// that know what they wrote — a PDF renderer, a PNG encoder — set it;
	// anything reading untrusted input leaves it empty and gets the
	// sniffed type instead.
	ContentType string
}

// Errors that callers branch on. Not-found is always fs.ErrNotExist so
// errors.Is works across backends and against the standard library's own
// tooling; these are the conditions that have no standard equivalent.
var (
	// ErrKeyInvalid reports a key the package will not address: absolute
	// paths, traversal segments, backslashes, control characters, or
	// anything else the key grammar rejects. Wrapping ErrKeyInvalid is
	// the store saying "this key is malformed", not "this key is not
	// present" — the second one is fs.ErrNotExist.
	ErrKeyInvalid = errors.New("blob: invalid key")

	// ErrKeyExists reports a Put whose key is already taken. Only stores
	// with uniqueness arbitration produce it — blob/catalog does, plain
	// filesystem and object-store backends replace instead.
	ErrKeyExists = errors.New("blob: key already exists")

	// ErrTooLarge reports a stream that exceeded the caller's size limit
	// mid-Put. Nothing is stored visible; the error exists so the handler
	// can answer 413 rather than a generic 500.
	ErrTooLarge = errors.New("blob: object exceeds the size limit")

	// ErrNotSupported reports a capability the backend does not have,
	// such as presigning against the filesystem store.
	ErrNotSupported = errors.New("blob: not supported by this store")
)
