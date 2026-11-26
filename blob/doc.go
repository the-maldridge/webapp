// Package blob stores binary objects: files a browser posted, documents an
// application generated, anything that is bytes first and metadata second.
//
// It is a building block, not a feature. The package owns the put/serve
// path — getting bytes in under a size limit, parking them on a backend,
// and streaming them back with headers that cannot store a cross-site
// script — and it owns nothing above that. Who may upload, who may read,
// what a blob belongs to, and what happens to it next are the
// application's decisions, made by wrapping these handlers in whatever
// middleware the application already has. A Store is also usable with no
// HTTP at all.
//
// Three pieces fit together, and each is optional on its own:
//
//   - This package: the Store interface, a filesystem backend, and the two
//     HTTP handlers. The only dependencies are the standard library.
//   - blob/catalog: an optional gorm decorator over any Store that records
//     what was written, which makes the collection searchable and enforces
//     key uniqueness before any bytes are written.
//   - blob/s3: an S3-compatible backend in a module of its own, so the
//     minio dependency is paid for only by applications that point their
//     blobs at an object store.
//
// # Keys
//
// A key addresses one object and is app-owned: shared buckets have paths
// an application must be able to name, so an application-supplied key
// always wins, and an empty key gets a generated random one. The package
// never derives a key from a filename. Keys are validated on every
// operation — relative, /-separated segments of [A-Za-z0-9][A-Za-z0-9._-]*
// — which makes path traversal unrepresentable on the filesystem backend
// rather than filtered against. The flip side belongs to the application
// now: app-chosen keys are guessable by construction, and the package has
// no opinion about who is asking.
//
// # Serving
//
// ServeHandler answers with the content type the package sniffed on the
// way in, never the type the browser claimed, sets X-Content-Type-Options:
// nosniff always, and renders inline only the content types on an explicit
// safe list; everything else gets Content-Disposition: attachment. A
// user-uploaded HTML or SVG document served inline from the application's
// own origin is a stored XSS by construction, and the allowlist is what
// keeps that from being the default.
package blob
