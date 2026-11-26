package catalog_test

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/the-maldridge/webapp/blob"
	"github.com/the-maldridge/webapp/blob/blobtest"
	"github.com/the-maldridge/webapp/blob/catalog"
	"github.com/the-maldridge/webapp/db"
)

// newCatalog wires a Catalog over a real FS backend and a real SQLite
// database, because every promise this package makes is about the
// seam between the two and a fake of either half would test the fake.
func newCatalog(t *testing.T, opts ...catalog.Option) (*catalog.Catalog, *blob.FS, *db.DB) {
	t.Helper()
	d, err := db.New(
		db.WithDriver(db.DriverSQLite),
		db.WithEnvPrefix("BLOBTEST"),
		db.WithPath(filepath.Join(t.TempDir(), "catalog.db")),
		db.WithAutoMigrate(catalog.Blob{}),
	)
	if err != nil {
		t.Fatalf("db.New: %v", err)
	}
	t.Cleanup(func() { d.Close() })

	store, err := blob.NewFS(t.TempDir())
	if err != nil {
		t.Fatalf("blob.NewFS: %v", err)
	}
	t.Cleanup(func() { store.Close() })

	c, err := catalog.New(store, d, opts...)
	if err != nil {
		t.Fatalf("catalog.New: %v", err)
	}
	return c, store, d
}

func put(t *testing.T, s blob.Store, key, body string, opts blob.PutOptions) blob.Info {
	t.Helper()
	info, err := s.Put(context.Background(), key, strings.NewReader(body), opts)
	if err != nil {
		t.Fatalf("Put(%q): %v", key, err)
	}
	return info
}

// TestContract runs the shared store contract against the catalog in
// overwrite mode. The contract describes blob.Store semantics, and the
// only rule the default exclusive mode bends is that a second Put to a
// taken key fails instead of replacing; with replacement opted into,
// the catalog must be indistinguishable from a plain backend.
func TestContract(t *testing.T) {
	c, _, _ := newCatalog(t, catalog.WithAllowOverwrite(true))
	blobtest.RunStoreContract(t, "catalog", c)
}

func TestExclusivePutRejectsTakenKey(t *testing.T) {
	c, _, _ := newCatalog(t)
	ctx := context.Background()

	put(t, c, "notes/a", "first", blob.PutOptions{Filename: "a.txt"})

	_, err := c.Put(ctx, "notes/a", strings.NewReader("second"), blob.PutOptions{})
	if !errors.Is(err, blob.ErrKeyExists) {
		t.Fatalf("second Put error = %v, want blob.ErrKeyExists", err)
	}

	obj, err := c.Get(ctx, "notes/a")
	if err != nil {
		t.Fatalf("Get after rejected Put: %v", err)
	}
	defer obj.Close()
	got, err := io.ReadAll(obj)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != "first" {
		t.Fatalf("object after rejected Put = %q, want %q", got, "first")
	}
}

// TestConcurrentExclusivePut pins the arbitration: exactly one of two
// racing writers wins, and the loser fails without touching the bytes.
// Without the unique index both would write, and which one "won" would
// depend on filesystem rename order rather than on the database.
func TestConcurrentExclusivePut(t *testing.T) {
	c, _, _ := newCatalog(t)
	ctx := context.Background()

	var wg sync.WaitGroup
	var mu sync.Mutex
	var ok, exists int
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.Put(ctx, "race/key", strings.NewReader("payload"), blob.PutOptions{})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case errors.Is(err, blob.ErrKeyExists):
				exists++
			default:
				t.Errorf("unexpected Put error: %v", err)
			}
		}()
	}
	wg.Wait()

	if ok != 1 || exists != 1 {
		t.Fatalf("race outcome: %d succeeded, %d existed; want 1 and 1", ok, exists)
	}
}

// errReader delivers a few bytes and then fails, the mid-stream shape of
// a disconnected upload.
type errReader struct{ remaining int }

func (e *errReader) Read(p []byte) (int, error) {
	if e.remaining <= 0 {
		return 0, errors.New("connection reset")
	}
	n := min(len(p), e.remaining)
	for i := range n {
		p[i] = 'x'
	}
	e.remaining -= n
	return n, nil
}

func TestFailedPutReleasesKey(t *testing.T) {
	c, _, _ := newCatalog(t)
	ctx := context.Background()

	_, err := c.Put(ctx, "tmp/retry", &errReader{remaining: 4096}, blob.PutOptions{})
	if err == nil {
		t.Fatal("Put with failing reader returned nil error")
	}

	if _, err := c.Stat(ctx, "tmp/retry"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Stat after failed Put = %v, want fs.ErrNotExist", err)
	}

	// The reservation must be gone, or a retry of a transiently failed
	// upload could never store this key again.
	put(t, c, "tmp/retry", "eventually", blob.PutOptions{})
}

func TestUnwrittenRowIsInvisible(t *testing.T) {
	c, _, d := newCatalog(t)
	ctx := context.Background()

	// Stand in for a crash between reservation and write: the row
	// exists, the object never arrived.
	if err := db.G[catalog.Blob](d).Create(ctx, &catalog.Blob{Key: "ghost/one"}); err != nil {
		t.Fatalf("insert ghost: %v", err)
	}

	if _, err := c.Stat(ctx, "ghost/one"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Stat of ghost = %v, want fs.ErrNotExist", err)
	}
	if _, err := c.Get(ctx, "ghost/one"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Get of ghost = %v, want fs.ErrNotExist", err)
	}
}

func TestDeleteRemovesRow(t *testing.T) {
	c, store, _ := newCatalog(t)
	ctx := context.Background()

	put(t, c, "docs/gone", "bye", blob.PutOptions{})
	if err := c.Delete(ctx, "docs/gone"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.Stat(ctx, "docs/gone"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("underlying still present after Delete: %v", err)
	}
	rows, total, err := c.Search(ctx, catalog.Query{KeyPrefix: "docs/"})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if total != 0 || len(rows) != 0 {
		t.Fatalf("row survived Delete: %+v", rows)
	}

	if err := c.Delete(ctx, "docs/gone"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Delete of missing key = %v, want fs.ErrNotExist", err)
	}
}

func TestSearch(t *testing.T) {
	c, _, _ := newCatalog(t)
	ctx := context.Background()

	put(t, c, "docs/one", "alpha", blob.PutOptions{Filename: "a%b.txt", ContentType: "text/plain"})
	put(t, c, "docs/two", "beta", blob.PutOptions{Filename: "aXb.txt", ContentType: "text/plain"})
	put(t, c, "media/three", "gamma", blob.PutOptions{Filename: "clip.png", ContentType: "image/png"})

	t.Run("filename-escaping", func(t *testing.T) {
		// An unescaped % would be a wildcard and also match "aXb.txt".
		_, total, err := c.Search(ctx, catalog.Query{FilenameContains: "a%b"})
		if err != nil {
			t.Fatal(err)
		}
		if total != 1 {
			t.Fatalf("FilenameContains %q matched %d rows, want 1", "a%b", total)
		}
	})

	t.Run("key-prefix", func(t *testing.T) {
		_, total, err := c.Search(ctx, catalog.Query{KeyPrefix: "docs/"})
		if err != nil {
			t.Fatal(err)
		}
		if total != 2 {
			t.Fatalf("KeyPrefix docs/ matched %d, want 2", total)
		}
	})

	t.Run("content-type", func(t *testing.T) {
		rows, total, err := c.Search(ctx, catalog.Query{ContentType: "image/png"})
		if err != nil {
			t.Fatal(err)
		}
		if total != 1 || rows[0].Key != "media/three" {
			t.Fatalf("ContentType search = %d rows %v, want media/three", total, rows)
		}
	})

	t.Run("created-window", func(t *testing.T) {
		future := time.Now().Add(time.Hour)
		_, total, err := c.Search(ctx, catalog.Query{CreatedBefore: &future})
		if err != nil {
			t.Fatal(err)
		}
		if total != 3 {
			t.Fatalf("CreatedBefore future = %d, want 3", total)
		}
		if _, total, err := c.Search(ctx, catalog.Query{CreatedAfter: &future}); err != nil || total != 0 {
			t.Fatalf("CreatedAfter future = %d, %v; want 0, nil", total, err)
		}
	})

	t.Run("pagination", func(t *testing.T) {
		rows, total, err := c.Search(ctx, catalog.Query{Page: 2, Size: 2})
		if err != nil {
			t.Fatal(err)
		}
		if total != 3 || len(rows) != 1 {
			t.Fatalf("page 2 of size 2 = %d rows, total %d; want 1 row, total 3", len(rows), total)
		}
	})
}

func TestReconcile(t *testing.T) {
	c, store, d := newCatalog(t)
	ctx := context.Background()

	put(t, c, "keep", "stays", blob.PutOptions{})
	put(t, c, "gone", "vanishes", blob.PutOptions{})
	if err := store.Delete(ctx, "gone"); err != nil {
		t.Fatalf("underlying Delete: %v", err)
	}
	if err := db.G[catalog.Blob](d).Create(ctx, &catalog.Blob{Key: "placeholder"}); err != nil {
		t.Fatalf("insert placeholder: %v", err)
	}

	report, err := c.Reconcile(ctx)
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if report.Checked != 3 || report.Removed != 2 || report.Errors != 0 {
		t.Fatalf("report = %+v, want checked 3 removed 2 errors 0", report)
	}

	_, total, err := c.Search(ctx, catalog.Query{KeyPrefix: "gone"})
	if err != nil || total != 0 {
		t.Fatalf("ghost row survived: total %d err %v", total, err)
	}
	_, total, err = c.Search(ctx, catalog.Query{KeyPrefix: "keep"})
	if err != nil || total != 1 {
		t.Fatalf("live row removed: total %d err %v", total, err)
	}
}

func TestPresignUnsupported(t *testing.T) {
	c, _, _ := newCatalog(t)
	if _, _, err := c.PresignGET(context.Background(), "any", time.Minute); !errors.Is(err, blob.ErrNotSupported) {
		t.Fatalf("PresignGET = %v, want blob.ErrNotSupported", err)
	}
	if _, _, err := c.PresignPUT(context.Background(), "any", time.Minute); !errors.Is(err, blob.ErrNotSupported) {
		t.Fatalf("PresignPUT = %v, want blob.ErrNotSupported", err)
	}
}

func TestOverwriteKeepsRowCurrent(t *testing.T) {
	c, _, _ := newCatalog(t, catalog.WithAllowOverwrite(true))
	ctx := context.Background()

	first := put(t, c, "docs/v", "one", blob.PutOptions{Filename: "v1.txt"})
	second := put(t, c, "docs/v", "two-three", blob.PutOptions{Filename: "v2.txt"})

	if second.Size != 9 || second.SHA256 == first.SHA256 {
		t.Fatalf("second Put info = %+v, want updated size and digest", second)
	}
	rows, total, err := c.Search(ctx, catalog.Query{KeyPrefix: "docs/"})
	if err != nil || total != 1 {
		t.Fatalf("overwrite left %d rows, want 1 (err %v)", total, err)
	}
	if rows[0].Size != 9 || rows[0].SHA256 != second.SHA256 || rows[0].Filename != "v2.txt" {
		t.Fatalf("row is stale after overwrite: %+v", rows[0])
	}
}

func TestLongFilenameTruncatedInRow(t *testing.T) {
	c, _, _ := newCatalog(t)
	long := strings.Repeat("é", 200) // 400 bytes, 200 runes
	put(t, c, "docs/long", "x", blob.PutOptions{Filename: long})

	rows, _, err := c.Search(context.Background(), catalog.Query{KeyPrefix: "docs/"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(rows))
	}
	if len(rows[0].Filename) > 255 || !utf8.ValidString(rows[0].Filename) {
		t.Fatalf("row filename not truncated to a rune boundary: %d bytes", len(rows[0].Filename))
	}
	// The stored object keeps the full name; only the row is truncated.
	info, err := c.Stat(context.Background(), "docs/long")
	if err != nil {
		t.Fatal(err)
	}
	if info.Filename != long {
		t.Fatal("Stat should report the full stored filename")
	}
}

func TestModels(t *testing.T) {
	c, _, _ := newCatalog(t)
	models := c.Models()
	if len(models) != 1 {
		t.Fatalf("Models returned %d, want 1", len(models))
	}
	if _, ok := models[0].(catalog.Blob); !ok {
		t.Fatalf("Models returned %T, want catalog.Blob", models[0])
	}
}
