// Package s3 stores blobs in an S3-compatible object store.
//
// It is a nested module on purpose: the S3 client and its dependency tree
// belong to deployments that talk to S3, and the framework core — the part
// every application pulls in — has no business carrying them. The
// filesystem backend answers the small and self-hosted case; this answers
// everything that wants a bucket. MinIO is the reference server, since
// that is the deployment this framework's self-hosted posture implies, and
// the deviations plain Amazon S3 makes are documented where they bite.
//
// # Metadata
//
// The S3 protocol has no sidecar and no extended attributes, so object
// metadata lives in x-amz-user-metadata: sha256, filename, declared-type,
// with the content type in the protocol's own Content-Type field. Uploads
// stream in one pass with an unknown length, and a digest of the whole is
// not knowable until the last byte is accepted — by which time the
// request that could carry it has been sent. The digest is therefore
// attached afterwards with a server-side self-copy that replaces metadata
// in place, the standard object-store idiom. It is nearly free on MinIO
// and billed as a full copy on Amazon, and if that second request fails
// the object is already durable: the upload reports success, the digest
// it computed is returned, and Stat simply reports no digest until the
// object is rewritten. Losing a cached digest is a degraded ETag; failing
// an upload that completed would force a multi-gigabyte resend.
//
// Filenames arrive from browsers and are not header-safe, so the
// filename metadata is percent-encoded on the way in and decoded on the
// way out; anything already stored that cannot be decoded is reported
// verbatim rather than dropped.
//
// # Keys
//
// Keys follow the blob package grammar; a store-wide prefix
// (WithBucketPrefix) is joined ahead of them, so several applications can
// share a bucket without colliding or seeing each other's listings.
//
// # Reading
//
// S3 objects opened through Get seek: the returned object re-requests
// ranged reads on demand, which is what lets the serve path use Range
// requests and conditional requests against a bucket without proxying
// the whole object.
package s3
