package catalog

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/the-maldridge/webapp/blob"
	"github.com/the-maldridge/webapp/db"
)

// Blob is one cataloged object. The columns mirror blob.Info because the
// catalog's only honest purpose is to answer questions about stored
// objects; anything application-specific (owner, purpose, lifecycle)
// belongs in the application's own model with a key column referencing
// this one, not in extra columns here.
//
// Key carries the unique index that makes the row the arbiter of key
// ownership during Put, so it is indexed by construction rather than by
// hope. SHA256 is indexed without uniqueness: "find every copy of this
// exact file" is a legitimate question, and the same bytes under two
// keys is a legitimate answer.
type Blob struct {
	ID       uint   `gorm:"primaryKey"`
	Key      string `gorm:"size:1024;uniqueIndex;not null"`
	Size     int64
	SHA256   string `gorm:"size:64;index"`
	Filename string `gorm:"size:255"`

	// ContentType is the type ServeHandler sends; DeclaredType is the
	// uploader's claim. Both are stored, mirroring blob.Info, so the
	// divergence stays auditable after the fact.
	ContentType  string `gorm:"size:255"`
	DeclaredType string `gorm:"size:255"`

	CreatedAt time.Time
	UpdatedAt time.Time
}

// TableName pins the table name.
func (Blob) TableName() string { return "blob_objects" }

// Catalog is a blob.Store that keeps a database row for every object in
// the store it wraps. See the package doc for the consistency model.
//
// A Catalog is safe for concurrent use; the wrapped Store and database
// must be too.
type Catalog struct {
	store     blob.Store
	presigner blob.Presigner
	d         *db.DB
	log       *slog.Logger

	allowOverwrite bool
}

// Compile-time proof that the decorator satisfies everything it claims.
var (
	_ blob.Store     = (*Catalog)(nil)
	_ blob.Presigner = (*Catalog)(nil)
)

// Option configures a Catalog at construction. Errors in an option are
// fatal to New; nothing is validated at request time.
type Option func(*Catalog) error

// WithAllowOverwrite changes Put's conflict policy. The default (false)
// is exclusive-create: a Put whose key is already cataloged fails with
// blob.ErrKeyExists before the upload stream is read, which is what
// keeps two browsers racing on the same generated key from burning
// bandwidth on a doomed request. Passing true makes Put replace, like
// the underlying stores do: the object is written first and the row
// follows, so a database failure after the write leaves the stored
// bytes newer than their catalog row until the next write or a manual
// fix. Choose the default unless the application regenerates versions
// under stable keys.
func WithAllowOverwrite(allow bool) Option {
	return func(c *Catalog) error {
		c.allowOverwrite = allow
		return nil
	}
}

// WithLogger sends the catalog's drift and cleanup warnings to l.
// Without it slog.Default is used.
func WithLogger(l *slog.Logger) Option {
	return func(c *Catalog) error {
		if l == nil {
			return errors.New("catalog: WithLogger: nil")
		}
		c.log = l
		return nil
	}
}

// New wraps store with a database inventory in d. The catalog's table is
// created by migration like any other model: pass the Catalog to
// WithComponent or RegisterComponent, or add Blob{} to WithAutoMigrate.
//
// If store implements blob.Presigner the Catalog forwards presigning to
// it; otherwise PresignGET and PresignPUT report blob.ErrNotSupported.
// The capability is decided once here because the wrapped store never
// changes.
func New(store blob.Store, d *db.DB, opts ...Option) (*Catalog, error) {
	if store == nil {
		return nil, errors.New("catalog: New: nil store")
	}
	if d == nil {
		return nil, errors.New("catalog: New: nil database")
	}
	c := &Catalog{
		store: store,
		d:     d,
		log:   slog.Default(),
	}
	if p, ok := store.(blob.Presigner); ok {
		c.presigner = p
	}
	for _, opt := range opts {
		if err := opt(c); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// Models returns the catalog's models, matching the webapp.Component
// shape so an application can register the Catalog itself and have its
// table migrate with the rest.
func (c *Catalog) Models() []any { return []any{Blob{}} }

// Put stores the object in the underlying backend and records it.
//
// The default mode reserves the key by inserting the row first: the
// unique index is the arbiter, so exactly one racing writer wins, the
// loser learns before streaming any bytes, and a write that then fails
// removes the reservation. The reserved-but-unwritten window is visible
// only to Put itself: Get and Stat ask the underlying store first, and
// the bytes are not there yet.
func (c *Catalog) Put(ctx context.Context, key string, r io.Reader, opts blob.PutOptions) (blob.Info, error) {
	if key == "" {
		return c.putGenerated(ctx, r, opts)
	}
	if c.allowOverwrite {
		return c.putOverwrite(ctx, key, r, opts)
	}

	row := Blob{Key: key}
	if err := db.G[Blob](c.d).Create(ctx, &row); err != nil {
		if isUniqueViolation(err) {
			return blob.Info{}, fmt.Errorf("%w: %q", blob.ErrKeyExists, key)
		}
		return blob.Info{}, err
	}

	info, err := c.store.Put(ctx, key, r, opts)
	if err != nil {
		// Release the reservation so the key is free for a retry. If
		// this cleanup itself fails the placeholder remains; it serves
		// nothing (Stat reports fs.ErrNotExist) and Reconcile removes
		// it, so the failure is logged garbage, not lost data.
		if delErr := c.deleteRow(ctx, key); delErr != nil {
			c.log.ErrorContext(ctx, "catalog: placeholder row survived a failed put",
				"key", key, "error", delErr)
		}
		return blob.Info{}, err
	}

	if err := c.updateRow(ctx, key, info); err != nil {
		// The bytes exist but the row is a placeholder, which would
		// catalog the object as empty forever. Undo both halves rather
		// than keep a lying row.
		if delErr := c.store.Delete(ctx, key); delErr != nil && !errors.Is(delErr, fs.ErrNotExist) {
			c.log.ErrorContext(ctx, "catalog: rollback of object after row update failed",
				"key", key, "error", delErr)
		}
		if delErr := c.deleteRow(ctx, key); delErr != nil {
			c.log.ErrorContext(ctx, "catalog: rollback of row failed",
				"key", key, "error", delErr)
		}
		return blob.Info{}, fmt.Errorf("catalog: recording object metadata: %w", err)
	}
	return info, nil
}

// putGenerated lets the backend choose the key, which the row-first
// reservation cannot do — the key is not known until the write is done.
// Generated keys are unguessable, so the race the reservation exists for
// does not arise, and the row can follow the object. A row insert that
// fails takes the object with it: unlisted bytes are the one state the
// package treats as pure waste.
func (c *Catalog) putGenerated(ctx context.Context, r io.Reader, opts blob.PutOptions) (blob.Info, error) {
	info, err := c.store.Put(ctx, "", r, opts)
	if err != nil {
		return blob.Info{}, err
	}
	row := rowFor(info.Key, info)
	if err := db.G[Blob](c.d).Create(ctx, &row); err != nil {
		if delErr := c.store.Delete(ctx, info.Key); delErr != nil && !errors.Is(delErr, fs.ErrNotExist) {
			c.log.ErrorContext(ctx, "catalog: cleanup of unrecorded object failed",
				"key", info.Key, "error", delErr)
		}
		return blob.Info{}, fmt.Errorf("catalog: recording object metadata: %w", err)
	}
	return info, nil
}

// putOverwrite writes the object first and upserts the row on the key's
// unique index, leaving CreatedAt from the original insert alone. The
// window where the bytes are newer than the row is the documented price
// of this mode; see WithAllowOverwrite.
func (c *Catalog) putOverwrite(ctx context.Context, key string, r io.Reader, opts blob.PutOptions) (blob.Info, error) {
	info, err := c.store.Put(ctx, key, r, opts)
	if err != nil {
		return blob.Info{}, err
	}
	row := rowFor(key, info)
	err = db.G[Blob](c.d, clause.OnConflict{
		Columns: []clause.Column{{Name: "key"}},
		DoUpdates: clause.AssignmentColumns([]string{
			"size", "sha256", "filename", "content_type", "declared_type", "updated_at",
		}),
	}).Create(ctx, &row)
	if err != nil {
		return blob.Info{}, fmt.Errorf("catalog: recording object metadata: %w", err)
	}
	return info, nil
}

// Get opens the object from the underlying store, then enriches the
// metadata with the catalog row.
//
// The underlying store is consulted first and is the authority on
// existence: a placeholder or ghost row must read as fs.ErrNotExist, not
// as an object. A database failure during enrichment does not fail the
// read — the bytes and the store's own metadata are already correct — it
// is logged and the unenriched Info is returned. Reads degrade; writes
// never do.
func (c *Catalog) Get(ctx context.Context, key string) (*blob.Object, error) {
	obj, err := c.store.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	row, err := c.rowByKey(ctx, key)
	if err != nil {
		c.log.WarnContext(ctx, "catalog: metadata lookup failed, serving stored metadata",
			"key", key, "error", err)
	} else if row != nil {
		mergeInfo(&obj.Info, row)
	}
	return obj, nil
}

// Stat returns the underlying metadata, enriched with the catalog row on
// the same terms as Get.
func (c *Catalog) Stat(ctx context.Context, key string) (blob.Info, error) {
	info, err := c.store.Stat(ctx, key)
	if err != nil {
		return blob.Info{}, err
	}
	row, err := c.rowByKey(ctx, key)
	if err != nil {
		c.log.WarnContext(ctx, "catalog: metadata lookup failed, serving stored metadata",
			"key", key, "error", err)
	} else if row != nil {
		mergeInfo(&info, row)
	}
	return info, nil
}

// Delete removes the object first and the row second.
//
// The order is the package's safety rule made concrete: a row without
// bytes is a visible 404 that Reconcile can repair, while bytes without
// a row are storage nobody can find. If the object is already gone the
// ghost row is still removed — the caller wants this key erased, and
// leaving the tombstone would make it outlive its purpose — and
// fs.ErrNotExist is reported so errors.Is still works.
func (c *Catalog) Delete(ctx context.Context, key string) error {
	err := c.store.Delete(ctx, key)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	_, rowErr := db.G[Blob](c.d).Where("key = ?", key).Delete(ctx)
	if errors.Is(err, fs.ErrNotExist) {
		if rowErr != nil {
			c.log.WarnContext(ctx, "catalog: ghost row could not be removed during delete",
				"key", key, "error", rowErr)
		}
		return err
	}
	if rowErr != nil {
		return fmt.Errorf("catalog: object deleted but its row remains: %w", rowErr)
	}
	return nil
}

// PresignGET forwards to the wrapped store. A Catalog over a store
// without presigning reports blob.ErrNotSupported.
func (c *Catalog) PresignGET(ctx context.Context, key string, expiry time.Duration) (string, time.Time, error) {
	if c.presigner == nil {
		return "", time.Time{}, fmt.Errorf("catalog: PresignGET: %w", blob.ErrNotSupported)
	}
	return c.presigner.PresignGET(ctx, key, expiry)
}

// PresignPUT forwards to the wrapped store, with the same caveat the
// blob.Presigner interface carries: no size cap is enforceable through
// a presigned URL.
func (c *Catalog) PresignPUT(ctx context.Context, key string, expiry time.Duration) (string, time.Time, error) {
	if c.presigner == nil {
		return "", time.Time{}, fmt.Errorf("catalog: PresignPUT: %w", blob.ErrNotSupported)
	}
	return c.presigner.PresignPUT(ctx, key, expiry)
}

// Query is the filter set for Search. The zero value matches every
// cataloged object, which is a page-sized way of asking for the whole
// inventory.
type Query struct {
	// FilenameContains is a literal substring of the original upload
	// name; the LIKE metacharacters in it are escaped, so searching for
	// "100%" finds files named with a percent sign and not every file
	// beginning with "100".
	FilenameContains string

	// ContentType is an exact media type match, because "image" matching
	// "image/png" by prefix would invent semantics the field name does
	// not carry.
	ContentType string

	// KeyPrefix is a literal prefix of the storage key.
	KeyPrefix string

	// CreatedAfter and CreatedBefore bound CreatedAt, either alone.
	CreatedAfter  *time.Time
	CreatedBefore *time.Time

	// Page and Size paginate the result, clamped by db.ClampPage.
	Page, Size int
}

// Search returns one page of cataloged objects newest first, plus the
// total count matching the filter so callers can render a pager.
//
// Results are rows, not blob.Info: Search exists for inventory screens,
// and a caller that needs to serve one of the hits opens it by key
// through Get or Stat and gets the underlying store's freshest truth.
func (c *Catalog) Search(ctx context.Context, q Query) ([]Blob, int64, error) {
	// The generic chain only yields the re-filterable interface after
	// the first Where, and every filter here is optional, so the query
	// opens with a tautology that both supported drivers accept.
	chain := db.G[Blob](c.d).Where("1 = 1")
	if q.FilenameContains != "" {
		chain = chain.Where("filename LIKE ? ESCAPE '\\'", "%"+likeEscape(q.FilenameContains)+"%")
	}
	if q.ContentType != "" {
		chain = chain.Where("content_type = ?", q.ContentType)
	}
	if q.KeyPrefix != "" {
		chain = chain.Where("key LIKE ? ESCAPE '\\'", likeEscape(q.KeyPrefix)+"%")
	}
	if q.CreatedAfter != nil {
		chain = chain.Where("created_at >= ?", *q.CreatedAfter)
	}
	if q.CreatedBefore != nil {
		chain = chain.Where("created_at <= ?", *q.CreatedBefore)
	}

	total, err := chain.Count(ctx, "id")
	if err != nil {
		return nil, 0, err
	}
	page, size := db.ClampPage(q.Page, q.Size)
	rows, err := chain.Order("created_at DESC, id DESC").
		Scopes(db.PaginateScope(page, size)).
		Find(ctx)
	if err != nil {
		return nil, 0, err
	}
	return rows, total, nil
}

// ReconcileReport counts the passes of a Reconcile.
type ReconcileReport struct {
	// Checked is the number of catalog rows examined.
	Checked int
	// Removed is the number of rows deleted because their object was
	// gone from the underlying store.
	Removed int
	// Errors is the number of rows whose underlying store or row delete
	// failed; those rows are left in place.
	Errors int
}

// Reconcile deletes catalog rows whose underlying object has vanished —
// someone removed a file with rm, a bucket lifecycle rule fired, a crash
// left a placeholder — and returns what it found.
//
// The catalog keeps the pair convergent under failures it causes itself;
// Reconcile closes the gap created by failures it does not, and it is
// meant to be a maintenance job or a boot task, not a request-path
// operation. It never invents rows: an object missing from the catalog
// but present in the store is a question about who bypassed the catalog,
// and the answer is not to guess metadata.
func (c *Catalog) Reconcile(ctx context.Context) (ReconcileReport, error) {
	const pageSize = 500
	var report ReconcileReport
	var after uint
	for {
		rows, err := db.G[Blob](c.d).
			Where("id > ?", after).
			Order("id ASC").
			Limit(pageSize).
			Find(ctx)
		if err != nil {
			return report, err
		}
		if len(rows) == 0 {
			return report, nil
		}
		for i := range rows {
			report.Checked++
			after = rows[i].ID
			if _, err := c.store.Stat(ctx, rows[i].Key); err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					if delErr := c.deleteRow(ctx, rows[i].Key); delErr != nil {
						report.Errors++
						c.log.WarnContext(ctx, "catalog: reconcile could not remove ghost row",
							"key", rows[i].Key, "error", delErr)
						continue
					}
					report.Removed++
					continue
				}
				report.Errors++
				c.log.WarnContext(ctx, "catalog: reconcile could not stat object",
					"key", rows[i].Key, "error", err)
			}
		}
	}
}

// rowByKey fetches the catalog row for key, returning (nil, nil) when
// there is none.
func (c *Catalog) rowByKey(ctx context.Context, key string) (*Blob, error) {
	row, err := db.G[Blob](c.d).Where("key = ?", key).First(ctx)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &row, nil
}

// deleteRow removes the catalog row for key. No rows affected is not an
// error; the caller is asserting absence, and absence is satisfied.
func (c *Catalog) deleteRow(ctx context.Context, key string) error {
	_, err := db.G[Blob](c.d).Where("key = ?", key).Delete(ctx)
	return err
}

// updateRow finalizes a reserved row with stored metadata, scoped by
// key.
//
// The update names its columns instead of handing the struct to the ORM:
// a whole-struct update writes every column, and the difference between
// a placeholder and a final row is precisely which columns are still
// zero. Zero rows affected is an error — the reservation disappearing
// under an in-flight write means something deleted it, and reporting a
// clean success then would be a lie.
func (c *Catalog) updateRow(ctx context.Context, key string, info blob.Info) error {
	res := c.d.Raw().WithContext(ctx).
		Model(&Blob{}).
		Where("key = ?", key).
		Updates(map[string]any{
			"size":          info.Size,
			"sha256":        info.SHA256,
			"filename":      truncate(info.Filename, 255),
			"content_type":  truncate(info.ContentType, 255),
			"declared_type": truncate(info.DeclaredType, 255),
		})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected != 1 {
		return fmt.Errorf("catalog: reservation for %q vanished", key)
	}
	return nil
}

// rowFor builds a catalog row from stored metadata, truncating the
// free-text fields to their column widths. Truncation is lossy by
// necessity — a browser will name a file whatever it likes — and only
// ever touches display metadata, never the key or the digest. It cuts
// on a rune boundary so a UTF-8 name survives as far as it can.
func rowFor(key string, info blob.Info) Blob {
	return Blob{
		Key:          key,
		Size:         info.Size,
		SHA256:       info.SHA256,
		Filename:     truncate(info.Filename, 255),
		ContentType:  truncate(info.ContentType, 255),
		DeclaredType: truncate(info.DeclaredType, 255),
	}
}

// mergeInfo fills the fields the underlying store left blank from the
// catalog row. The underlying values win because they describe the
// stored bytes; the row is annotation.
func mergeInfo(info *blob.Info, row *Blob) {
	if info.SHA256 == "" {
		info.SHA256 = row.SHA256
	}
	if info.ContentType == "" {
		info.ContentType = row.ContentType
	}
	if info.Filename == "" {
		info.Filename = row.Filename
	}
	if info.DeclaredType == "" {
		info.DeclaredType = row.DeclaredType
	}
}

// likeEscape escapes the LIKE metacharacters for use with a pattern
// paired to ESCAPE '\'. The backslash goes first or it would double the
// escaping applied to the others.
func likeEscape(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		switch r {
		case '\\', '%', '_':
			out = append(out, '\\', r)
		default:
			out = append(out, r)
		}
	}
	return string(out)
}

// truncate cuts s to at most max bytes without splitting a rune.
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	for max > 0 && !utf8.RuneStart(s[max]) {
		max--
	}
	return s[:max]
}

// isUniqueViolation reports whether an error is a constraint violation
// on a unique index.
//
// GORM does not normalize these across drivers, so the check has to be
// textual. Both drivers this package supports put recognizable tokens in
// the message: SQLite says "UNIQUE constraint failed", PostgreSQL says
// "duplicate key value violates unique constraint" with SQLSTATE 23505.
// Substring matching on driver-specific text is brittle in principle;
// the alternative is a pre-query existence check per write, which is
// both a race and slower, and correctness under the race matters more
// here than purity does.
func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint failed") ||
		strings.Contains(msg, "duplicate key value") ||
		strings.Contains(msg, "23505")
}
