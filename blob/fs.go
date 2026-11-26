package blob

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"time"
)

// metaDir is the subtree under an FS root that holds sidecar metadata.
//
// Metadata rides with the bytes so the filesystem backend is honest about
// the package's statelessness claim: a fresh process pointed at an
// existing tree can serve every object correctly with no database and no
// in-memory cache. Sidecars rather than extended attributes because xattrs
// are unavailable or silently off on NFS, vfat, and some container
// overlays, and a metadata scheme whose failure mode is "type detection
// quietly stops working" is a scheme that will quietly stop working.
//
// The key grammar forbids segments starting with a dot, so no object key
// can name a path inside this subtree; the trees cannot collide.
const metaDir = ".meta"

// tmpPrefix marks the temporary files Put moves into place. A file whose
// base name carries this prefix is garbage left by a crash or a canceled
// write, safe to sweep.
const tmpPrefix = ".tmp-"

// FS is a Store backed by a directory tree on a mounted filesystem.
//
// Every path operation goes through os.Root, which refuses absolute paths,
// traversal out of the tree, and symlinks followed across the boundary, at
// the syscall level (openat2 with RESOLVE_BENEATH where the kernel
// supports it). The package's key grammar is belt; this is braces. An
// application that points FS at a directory tree shared with something
// else still cannot be talked outside it.
//
// Layout: the object lives at <root>/<key>, its metadata at
// <root>/.meta/<key>.json. The key is stored as a path, which is the one
// concession to inspectability — an operator can look at the tree, and
// objects are ordinary files — and the reason the key grammar is tighter
// than "what a filesystem accepts".
type FS struct {
	root *os.Root
	dir  string
}

var _ Store = (*FS)(nil)

// NewFS opens (and creates, if missing) the directory dir as a blob root.
//
// The directory is opened once: every later operation is anchored to the
// descriptor rather than to the path, so a rename of the root underneath
// the process produces visible errors rather than writes to a
// lookalike directory that grabbed the old name.
func NewFS(dir string) (*FS, error) {
	if dir == "" {
		return nil, errors.New("blob: NewFS requires a directory")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("blob: create blob root %q: %w", dir, err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("blob: open blob root %q: %w", dir, err)
	}
	return &FS{root: root, dir: dir}, nil
}

// Dir returns the directory the store was opened on, for diagnostics.
func (f *FS) Dir() string { return f.dir }

// Close releases the root handle. Operations on a closed FS report errors;
// they do not panic.
func (f *FS) Close() error { return f.root.Close() }

// Put writes the object under a temporary name in its final directory,
// then moves it into place.
//
// The tmp-plus-rename is what gives Store its failure contract: readers
// only ever observe the final name, and a failed or canceled Put — disk
// full, size limit, context canceled — leaves the previous object intact
// because the final name was never touched. Same directory is not an
// optimization but a correctness requirement: rename(2) is atomic only
// within one filesystem.
//
// The metadata sidecar is written after the object is moved in. The bad
// window that leaves is a visible one by choice: an object with no
// sidecar serves as attachment/octet-stream (no type claim to trust), and
// an operator can see and repair it, which beats the reverse order's
// failure mode of a sidecar describing an object that does not exist —
// invisible in every listing until a Get dead-ends.
func (f *FS) Put(ctx context.Context, key string, r io.Reader, opts PutOptions) (Info, error) {
	if err := ctx.Err(); err != nil {
		return Info{}, err
	}
	key, err := f.resolvePutKey(key)
	if err != nil {
		return Info{}, err
	}

	tr := newTracker(r, opts.ContentType)

	dir := path.Dir(key)
	if err := f.root.MkdirAll(dir, 0o755); err != nil {
		return Info{}, fmt.Errorf("blob: create directory for %q: %w", key, err)
	}

	tmpName, err := f.createTmp(dir)
	if err != nil {
		return Info{}, err
	}
	tmpPath := path.Join(dir, tmpName)
	defer f.root.Remove(tmpPath) // no-op once the rename consumed it

	fh, err := f.root.OpenFile(tmpPath, os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return Info{}, fmt.Errorf("blob: open temp for %q: %w", key, err)
	}

	if _, err := io.Copy(fh, tr); err != nil {
		fh.Close()
		return Info{}, fmt.Errorf("blob: write %q: %w", key, err)
	}
	if err := fh.Sync(); err != nil {
		fh.Close()
		return Info{}, fmt.Errorf("blob: sync %q: %w", key, err)
	}
	if err := fh.Close(); err != nil {
		return Info{}, fmt.Errorf("blob: close %q: %w", key, err)
	}

	if err := f.root.Rename(tmpPath, key); err != nil {
		return Info{}, fmt.Errorf("blob: move %q into place: %w", key, err)
	}
	// The object is now visible; a metadata failure below removes it again
	// rather than leaving an object whose type nobody can vouch for.

	info := tr.finish(key)
	info.Filename = opts.Filename
	info.DeclaredType = opts.DeclaredType
	info.Modified = time.Now().UTC()

	if err := f.writeMeta(info); err != nil {
		f.root.Remove(key)
		return Info{}, fmt.Errorf("blob: write metadata for %q: %w", key, err)
	}
	return info, nil
}

// Get opens the object at key. The returned Object wraps the open file,
// which is an io.Seeker: serve paths get Range requests through
// http.ServeContent for free.
func (f *FS) Get(ctx context.Context, key string) (*Object, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := ValidateKey(key); err != nil {
		return nil, err
	}
	fh, err := f.root.Open(key)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("blob: get %q: %w", key, fs.ErrNotExist)
		}
		return nil, fmt.Errorf("blob: open %q: %w", key, err)
	}
	finfo, err := fh.Stat()
	if err != nil {
		fh.Close()
		return nil, fmt.Errorf("blob: stat %q: %w", key, err)
	}
	info := f.readMeta(key, finfo)
	return &Object{Info: info, ReadCloser: fh}, nil
}

// Stat returns the object's metadata without opening the body.
func (f *FS) Stat(ctx context.Context, key string) (Info, error) {
	if err := ctx.Err(); err != nil {
		return Info{}, err
	}
	if err := ValidateKey(key); err != nil {
		return Info{}, err
	}
	finfo, err := f.root.Stat(key)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Info{}, fmt.Errorf("blob: stat %q: %w", key, fs.ErrNotExist)
		}
		return Info{}, fmt.Errorf("blob: stat %q: %w", key, err)
	}
	return f.readMeta(key, finfo), nil
}

// Delete removes the object and its sidecar.
func (f *FS) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ValidateKey(key); err != nil {
		return err
	}
	// Existence is checked first because Remove would report success on a
	// missing sidecar either way, and the contract is that deleting a
	// missing object reports fs.ErrNotExist.
	if _, err := f.root.Stat(key); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("blob: delete %q: %w", key, fs.ErrNotExist)
		}
		return fmt.Errorf("blob: delete %q: %w", key, err)
	}
	if err := f.root.Remove(key); err != nil {
		return fmt.Errorf("blob: remove %q: %w", key, err)
	}
	if err := f.root.Remove(metaPath(key)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("blob: remove metadata for %q: %w", key, err)
	}
	return nil
}

// resolvePutKey validates an app-supplied key or generates a fresh one for
// the empty case.
func (f *FS) resolvePutKey(key string) (string, error) {
	if key == "" {
		return GenerateKey("")
	}
	if err := ValidateKey(key); err != nil {
		return "", err
	}
	return key, nil
}

// createTmp creates an exclusive temporary file in dir and returns its
// base name. The random suffix keeps concurrent Puts to different keys in
// the same directory from sharing a name; O_EXCL means the collision that
// would share one is instead an error the caller retries through a new
// Put.
func (f *FS) createTmp(dir string) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("blob: temp name: %w", err)
	}
	name := tmpPrefix + hex.EncodeToString(b[:])
	fh, err := f.root.OpenFile(path.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return "", fmt.Errorf("blob: create temp in %q: %w", dir, err)
	}
	if err := fh.Close(); err != nil {
		return "", fmt.Errorf("blob: close temp in %q: %w", dir, err)
	}
	return name, nil
}

// metaFile is the on-disk shape of a sidecar. Key and Size are absent
// because the path and the file say them; storing them twice invites the
// two copies to disagree.
type metaFile struct {
	SHA256       string    `json:"sha256"`
	Filename     string    `json:"filename,omitempty"`
	ContentType  string    `json:"content_type,omitempty"`
	DeclaredType string    `json:"declared_type,omitempty"`
	Modified     time.Time `json:"modified"`
}

func metaPath(key string) string { return path.Join(metaDir, key+".json") }

func (f *FS) writeMeta(info Info) error {
	if err := f.root.MkdirAll(path.Join(metaDir, path.Dir(info.Key)), 0o755); err != nil {
		return err
	}
	fh, err := f.root.Create(metaPath(info.Key))
	if err != nil {
		return err
	}
	enc := json.NewEncoder(fh)
	if err := enc.Encode(metaFile{
		SHA256:       info.SHA256,
		Filename:     info.Filename,
		ContentType:  info.ContentType,
		DeclaredType: info.DeclaredType,
		Modified:     info.Modified,
	}); err != nil {
		fh.Close()
		return err
	}
	return fh.Close()
}

// readMeta assembles an Info from the sidecar and the file's own stat,
// preferring the truth on disk for Size and the sidecar for the rest. A
// missing or unreadable sidecar yields a metadata-empty Info — served as
// attachment/octet-stream — rather than an error, because the object is
// still there and an application should be able to recover or delete it,
// not be locked out by its own metadata.
func (f *FS) readMeta(key string, finfo fs.FileInfo) Info {
	info := Info{Key: key, Size: finfo.Size(), Modified: finfo.ModTime().UTC()}
	fh, err := f.root.Open(metaPath(key))
	if err != nil {
		return info
	}
	defer fh.Close()
	var m metaFile
	if err := json.NewDecoder(fh).Decode(&m); err != nil {
		return info
	}
	info.SHA256 = m.SHA256
	info.Filename = m.Filename
	info.ContentType = m.ContentType
	info.DeclaredType = m.DeclaredType
	if !m.Modified.IsZero() {
		info.Modified = m.Modified.UTC()
	}
	return info
}
