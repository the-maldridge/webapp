package s3

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	"github.com/the-maldridge/webapp/blob"
)

// User metadata keys. Written lowercase; read case-insensitively, because
// the protocol round-trips them through HTTP headers and different servers
// canonicalize with different hands.
const (
	metaSHA256       = "sha256"
	metaFilename     = "filename"
	metaDeclaredType = "declared-type"
)

// sniffLen matches what http.DetectContentType reads.
const sniffLen = 512

// Store is a blob.Store backed by an S3-compatible bucket.
//
// A Store is safe for concurrent use; the underlying client manages its
// own connection pool.
type Store struct {
	client *minio.Client
	bucket string
	prefix string
	log    *slog.Logger
}

// Compile-time proof of both contracts; this backend always presigns.
var (
	_ blob.Store     = (*Store)(nil)
	_ blob.Presigner = (*Store)(nil)
)

// config collects option effects before the client is built, so every
// malformed combination fails in New rather than on first request.
type config struct {
	secure       bool
	region       string
	accessKey    string
	secretKey    string
	sessionToken string
	prefix       string
	log          *slog.Logger
}

// Option configures a Store at construction.
type Option func(*config) error

// WithStaticCredentials authenticates with an access key and secret (and,
// when a token accompanies them, with the token: that is the shape STS
// issues). Without it the client connects anonymously, which is correct
// only for public buckets.
func WithStaticCredentials(accessKey, secretKey string) Option {
	return func(c *config) error {
		if accessKey == "" || secretKey == "" {
			return errors.New("s3: WithStaticCredentials: empty key")
		}
		c.accessKey, c.secretKey = accessKey, secretKey
		return nil
	}
}

// WithSessionToken supplies the temporary-session token that accompanies
// STS-issued static credentials.
func WithSessionToken(token string) Option {
	return func(c *config) error {
		if token == "" {
			return errors.New("s3: WithSessionToken: empty")
		}
		c.sessionToken = token
		return nil
	}
}

// WithRegion pins the bucket's region. Empty lets the client discover it,
// which costs one redirect round trip on first use; servers without
// region discovery (most MinIO deployments) want an explicit value.
func WithRegion(region string) Option {
	return func(c *config) error {
		c.region = region
		return nil
	}
}

// WithSecure chooses HTTPS (the default) or plain HTTP. Turning it off is
// a statement that the network between this process and the endpoint is
// trusted; it exists for MinIO on a private network, not for convenience.
func WithSecure(secure bool) Option {
	return func(c *config) error {
		c.secure = secure
		return nil
	}
}

// WithBucketPrefix nests every object under prefix/, so several
// applications can share one bucket. The prefix obeys the blob key
// grammar itself — a prefix is a key minus the last segment — and gets
// the grammar's rejection of traversal for free.
func WithBucketPrefix(prefix string) Option {
	return func(c *config) error {
		if prefix == "" {
			return nil
		}
		if err := blob.ValidateKey(prefix); err != nil {
			return fmt.Errorf("s3: WithBucketPrefix: %w", err)
		}
		c.prefix = prefix
		return nil
	}
}

// WithLogger sends the digest-attach warnings to l; without it
// slog.Default is used.
func WithLogger(l *slog.Logger) Option {
	return func(c *config) error {
		if l == nil {
			return errors.New("s3: WithLogger: nil")
		}
		c.log = l
		return nil
	}
}

// New builds a Store for a bucket at endpoint (host:port, no scheme).
// Nothing contacts the network here: construction validates the shape of
// the configuration, and the first request is the first conversation.
func New(endpoint, bucket string, opts ...Option) (*Store, error) {
	if endpoint == "" {
		return nil, errors.New("s3: New: empty endpoint")
	}
	if bucket == "" {
		return nil, errors.New("s3: New: empty bucket")
	}
	cfg := config{secure: true, log: slog.Default()}
	for _, opt := range opts {
		if err := opt(&cfg); err != nil {
			return nil, err
		}
	}

	// A nil credentials source is minio-go's anonymous mode.
	var creds *credentials.Credentials
	switch {
	case cfg.accessKey != "" || cfg.secretKey != "":
		if cfg.accessKey == "" || cfg.secretKey == "" {
			return nil, errors.New("s3: access key and secret key must be given together")
		}
		creds = credentials.NewStaticV4(cfg.accessKey, cfg.secretKey, cfg.sessionToken)
	case cfg.sessionToken != "":
		return nil, errors.New("s3: a session token requires static credentials")
	}

	client, err := minio.New(endpoint, &minio.Options{
		Creds:  creds,
		Region: cfg.region,
		Secure: cfg.secure,
	})
	if err != nil {
		return nil, fmt.Errorf("s3: %w", err)
	}
	return &Store{
		client: client,
		bucket: bucket,
		prefix: cfg.prefix,
		log:    cfg.log,
	}, nil
}

// NewFromEnv builds a Store from environment variables, namespaced by
// prefix the way the db package namespaces its own: with the default
// prefix that is WEBAPP_BLOB_ENDPOINT, WEBAPP_BLOB_BUCKET,
// WEBAPP_BLOB_ACCESS_KEY, WEBAPP_BLOB_SECRET_KEY, WEBAPP_BLOB_SESSION_TOKEN,
// and WEBAPP_BLOB_SECURE. Endpoint and bucket are required; credentials
// are either both present or both absent, and absent means anonymous.
// SECURE defaults to true — plain HTTP is opt-in.
func NewFromEnv(prefix string) (*Store, error) {
	get := func(name string) string { return os.Getenv(prefix + "BLOB_" + name) }

	endpoint := get("ENDPOINT")
	if endpoint == "" {
		return nil, fmt.Errorf("s3: %sBLOB_ENDPOINT is not set", prefix)
	}
	bucket := get("BUCKET")
	if bucket == "" {
		return nil, fmt.Errorf("s3: %sBLOB_BUCKET is not set", prefix)
	}

	var opts []Option
	accessKey := get("ACCESS_KEY")
	secretKey := get("SECRET_KEY")
	switch {
	case accessKey != "" && secretKey != "":
		opts = append(opts, WithStaticCredentials(accessKey, secretKey))
	case accessKey != "" || secretKey != "":
		return nil, fmt.Errorf("s3: %sBLOB_ACCESS_KEY and %sBLOB_SECRET_KEY must be set together", prefix, prefix)
	}
	if token := get("SESSION_TOKEN"); token != "" {
		opts = append(opts, WithSessionToken(token))
	}
	if region := get("REGION"); region != "" {
		opts = append(opts, WithRegion(region))
	}
	secure := true
	if v := get("SECURE"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("s3: %sBLOB_SECURE: %w", prefix, err)
		}
		secure = b
	}
	opts = append(opts, WithSecure(secure))

	return New(endpoint, bucket, opts...)
}

// object maps a blob key to the full object name inside the bucket.
func (s *Store) object(key string) string {
	if s.prefix == "" {
		return key
	}
	return s.prefix + "/" + key
}

// check validates a key for an operation that cannot generate one.
func check(key string) error {
	return blob.ValidateKey(key)
}

// wrap attaches the key to every backend error and translates the
// protocol's several faces of "not here" into fs.ErrNotExist, which is
// what the blob contract promises callers. A wrong bucket name surfaces
// as one too: object stores answer 404 for buckets they decline to
// acknowledge, and pretending otherwise would invent an error class the
// protocol does not have.
func (s *Store) wrap(key string, err error) error {
	resp := minio.ToErrorResponse(err)
	if resp.StatusCode == http.StatusNotFound ||
		resp.Code == "NoSuchKey" || resp.Code == "NoSuchVersion" {
		return fmt.Errorf("s3: %q: %w (%s)", key, fs.ErrNotExist, err)
	}
	return fmt.Errorf("s3: %q: %w", key, err)
}

// Put streams the object up in one pass with an unknown length, hashing
// as it goes, then attaches the digest with a metadata self-copy. The
// returned Info is complete even when the attach fails; see the package
// doc for why that failure is a warning and not an error.
func (s *Store) Put(ctx context.Context, key string, r io.Reader, opts blob.PutOptions) (blob.Info, error) {
	if key == "" {
		var err error
		key, err = blob.GenerateKey("")
		if err != nil {
			return blob.Info{}, err
		}
	} else if err := check(key); err != nil {
		return blob.Info{}, err
	}

	// The content type must be decided before the first byte is sent,
	// and the type can only be learned from the first bytes; a sniffing
	// peek reconciles the two without buffering more than the sniff ever
	// reads.
	head, err := peek(r)
	if err != nil {
		return blob.Info{}, fmt.Errorf("s3: %q: %w", key, err)
	}
	contentType := opts.ContentType
	if contentType == "" {
		contentType = http.DetectContentType(head)
	}

	hasher := sha256.New()
	counter := &counting{r: io.TeeReader(io.MultiReader(bytes.NewReader(head), r), hasher)}

	meta := make(map[string]string, 3)
	if opts.Filename != "" {
		meta[metaFilename] = url.PathEscape(opts.Filename)
	}
	if opts.DeclaredType != "" {
		meta[metaDeclaredType] = opts.DeclaredType
	}

	_, err = s.client.PutObject(ctx, s.bucket, s.object(key), counter, -1, minio.PutObjectOptions{
		ContentType:  contentType,
		UserMetadata: meta,
	})
	if err != nil {
		return blob.Info{}, s.wrap(key, err)
	}

	info := blob.Info{
		Key:          key,
		Size:         counter.n,
		SHA256:       hex.EncodeToString(hasher.Sum(nil)),
		Filename:     opts.Filename,
		ContentType:  contentType,
		DeclaredType: opts.DeclaredType,
		Modified:     time.Now().UTC(),
	}

	meta[metaSHA256] = info.SHA256
	_, cerr := s.client.CopyObject(ctx,
		minio.CopyDestOptions{
			Bucket:          s.bucket,
			Object:          s.object(key),
			UserMetadata:    meta,
			ReplaceMetadata: true,
			ContentType:     contentType,
		},
		minio.CopySrcOptions{Bucket: s.bucket, Object: s.object(key)})
	if cerr != nil {
		s.log.WarnContext(ctx, "blob/s3: digest not persisted; Stat will report none until the object is rewritten",
			"key", key, "error", cerr)
	}
	return info, nil
}

// Get opens the object. The first Stat is issued eagerly so a missing key
// fails here, at open, rather than disguised as an empty read later.
func (s *Store) Get(ctx context.Context, key string) (*blob.Object, error) {
	if err := check(key); err != nil {
		return nil, err
	}
	o, err := s.client.GetObject(ctx, s.bucket, s.object(key), minio.GetObjectOptions{})
	if err != nil {
		return nil, s.wrap(key, err)
	}
	oi, err := o.Stat()
	if err != nil {
		o.Close()
		return nil, s.wrap(key, err)
	}
	return &blob.Object{Info: s.infoFrom(key, oi), ReadCloser: o}, nil
}

// Stat returns the object's metadata without its bytes.
func (s *Store) Stat(ctx context.Context, key string) (blob.Info, error) {
	if err := check(key); err != nil {
		return blob.Info{}, err
	}
	oi, err := s.client.StatObject(ctx, s.bucket, s.object(key), minio.StatObjectOptions{})
	if err != nil {
		return blob.Info{}, s.wrap(key, err)
	}
	return s.infoFrom(key, oi), nil
}

// Delete removes the object, after first asking whether it is there.
//
// The probe is not paranoia: S3 deletes are idempotent and answer success
// for keys that never existed, while the blob contract requires
// fs.ErrNotExist so callers' errors.Is checks work. One extra HEAD is the
// price of speaking the contract honestly.
func (s *Store) Delete(ctx context.Context, key string) error {
	if err := check(key); err != nil {
		return err
	}
	if _, err := s.client.StatObject(ctx, s.bucket, s.object(key), minio.StatObjectOptions{}); err != nil {
		return s.wrap(key, err)
	}
	if err := s.client.RemoveObject(ctx, s.bucket, s.object(key), minio.RemoveObjectOptions{}); err != nil {
		return s.wrap(key, err)
	}
	return nil
}

// PresignGET mints a time-limited download URL. The URL is a bearer
// credential for the object; keep its lifetime short.
func (s *Store) PresignGET(ctx context.Context, key string, expiry time.Duration) (string, time.Time, error) {
	if err := check(key); err != nil {
		return "", time.Time{}, err
	}
	u, err := s.client.PresignedGetObject(ctx, s.bucket, s.object(key), expiry, nil)
	if err != nil {
		return "", time.Time{}, s.wrap(key, err)
	}
	return u.String(), time.Now().Add(expiry), nil
}

// PresignPUT mints a time-limited upload URL. Two caveats ride along:
// the size of what arrives cannot be capped by a presigned request, and
// the upload bypasses this package entirely, so no digest is computed or
// persisted — Stat on such an object reports none. Use it for the
// large-video case it was designed for, and let the application record
// what arrived.
func (s *Store) PresignPUT(ctx context.Context, key string, expiry time.Duration) (string, time.Time, error) {
	if err := check(key); err != nil {
		return "", time.Time{}, err
	}
	u, err := s.client.PresignedPutObject(ctx, s.bucket, s.object(key), expiry)
	if err != nil {
		return "", time.Time{}, s.wrap(key, err)
	}
	return u.String(), time.Now().Add(expiry), nil
}

// infoFrom turns a protocol answer into a blob.Info.
func (s *Store) infoFrom(key string, oi minio.ObjectInfo) blob.Info {
	return blob.Info{
		Key:          key,
		Size:         oi.Size,
		SHA256:       metaGet(oi.UserMetadata, metaSHA256),
		Filename:     decodeFilename(metaGet(oi.UserMetadata, metaFilename)),
		ContentType:  oi.ContentType,
		DeclaredType: metaGet(oi.UserMetadata, metaDeclaredType),
		Modified:     oi.LastModified,
	}
}

// metaGet reads a user-metadata key case-insensitively: the map arrives
// from canonicalized HTTP headers, and hand-writing the canonical case of
// a key another implementation produced is how lookups miss.
func metaGet(meta map[string]string, want string) string {
	if v, ok := meta[want]; ok {
		return v
	}
	lower := strings.ToLower(want)
	for k, v := range meta {
		if strings.ToLower(k) == lower {
			return v
		}
	}
	return ""
}

// decodeFilename undoes the percent-encoding applied on write. Values
// that do not decode (objects written by something other than this
// package) are reported verbatim; a mangled display name is worth less
// than a lost one.
func decodeFilename(raw string) string {
	if decoded, err := url.PathUnescape(raw); err == nil {
		return decoded
	}
	return raw
}

// peek reads the leading sniff window without consuming past it. A short
// read is not an error: a 40-byte file has 40 bytes to sniff.
func peek(r io.Reader) ([]byte, error) {
	head := make([]byte, sniffLen)
	n, err := io.ReadFull(r, head)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	return head[:n], nil
}

// counting observes the byte total, because with an unknown-length upload
// the protocol does not report one back.
type counting struct {
	n int64
	r io.Reader
}

func (c *counting) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
