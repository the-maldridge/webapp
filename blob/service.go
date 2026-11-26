package blob

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
)

// Default limits, chosen for the deployment this framework targets — an
// internal, server-rendered application — and overridable per Service.
// The numbers are generous for a real attachment and small enough that a
// hostile client cannot make one request cost real money:
//
//   - 32 MiB per file, because a 4K video clip and a large PDF live below
//     it and nothing reasonable for a form upload lives above
//   - 10 files per request, because "attach multiple PDFs" wants room and
//     an unbounded part count makes cost a function of header cleverness
//   - 1 MiB of accompanying text fields, because form fields that big are
//     not form fields
const (
	DefaultMaxFileBytes int64 = 32 << 20
	DefaultMaxFiles           = 10
	DefaultFieldMemory  int64 = 1 << 20
)

// DefaultInlineTypes is the content-type allowlist that ServeHandler
// renders inline when a Service does not configure its own.
//
// The list is closed rather than "everything except the bad ones" because
// the correct default for an unknown type on your own origin is a
// download prompt, not a rendering decision. Images, PDF, plain text, and
// the uncontroversial audio/video containers are here because they are
// what a human expects to see when they click a link. SVG is absent by
// policy, not oversight: an SVG document is a script container, and
// sniffing cannot tell an innocent diagram from a payload, so inline SVG
// must be an explicit per-application choice.
func DefaultInlineTypes() []string {
	return []string{
		"image/png",
		"image/jpeg",
		"image/gif",
		"image/webp",
		"text/plain",
		"application/pdf",
		"audio/mpeg",
		"audio/ogg",
		"video/mp4",
		"video/webm",
	}
}

// Part identifies one file part of a multipart request to the KeyFunc.
type Part struct {
	// FieldName is the form field the file came from, which lets one
	// handler serve "avatar" and "document" fields with different key
	// shapes.
	FieldName string

	// Filename is the name the browser attached. Metadata only: the
	// application may use it to build a key, but the package never does
	// on its own, and the key grammar rejects anything traversal-shaped
	// the application copies out of it.
	Filename string

	// Index is the zero-based position among the file parts of this
	// request, so a multi-file upload can build N distinct keys without
	// parsing filenames for uniqueness.
	Index int
}

// Fields is the text (non-file) form fields collected so far, keyed by
// field name. A repeated field has repeated values in request order.
type Fields map[string][]string

// Result is one stored file from a Put request: everything the Store
// derived about the bytes, plus which form field they arrived on.
type Result struct {
	Info
	FieldName string
}

// KeyFunc decides the key for a file part.
//
// It sees only the text fields that appeared before this part — the wire
// has not delivered the rest — which is the same rule S3's own POST forms
// impose ("send key before the file"), so a form written for one works for
// the other. A field the key needs must therefore precede the file input
// in the rendered HTML, which the application controls, and a KeyFunc
// that finds its field missing returns an error naming it: the request
// fails at that part with that message, which is the loud failure a
// mis-ordered form deserves and the silent-key-substitution it is not.
//
// Returning an empty key falls back to a generated one. The returned key
// is validated regardless of source; a KeyFunc cannot smuggle a path the
// package would not otherwise address.
type KeyFunc func(p Part, fields Fields) (string, error)

// DoneFunc renders the response after every file part has been stored
// successfully.
//
// The package deliberately does not decide what success looks like: a
// browser form wants a 303 to its next page, a JSON client wants the keys
// as body, an admin tool wants something else again. DoneFunc is where the
// application decides, with the stored Results in hand — the keys are the
// application's to persist wherever ownership lives, because ownership is
// not this package's business.
type DoneFunc func(w http.ResponseWriter, r *http.Request, results []*Result)

// Service is the HTTP surface: an upload handler and a serve handler over
// one Store with one policy.
type Service struct {
	store        Store
	keyPrefix    string
	maxFileBytes int64
	maxFiles     int
	fieldMemory  int64
	keyFor       KeyFunc
	done         DoneFunc
	serveKey     func(*http.Request) string
	inline       map[string]bool
	log          *slog.Logger
}

// Option configures a Service. Options are applied in order and every
// argument is validated when the option is passed, not deferred to first
// request: a Service that constructed is a Service whose limits, inline
// list, and prefix are legal.
type Option func(*Service) error

// NewService builds the HTTP surface over store.
func NewService(store Store, opts ...Option) (*Service, error) {
	if store == nil {
		return nil, errors.New("blob: NewService requires a Store")
	}
	s := &Service{
		store:        store,
		maxFileBytes: DefaultMaxFileBytes,
		maxFiles:     DefaultMaxFiles,
		fieldMemory:  DefaultFieldMemory,
		inline:       map[string]bool{},
		log:          slog.Default(),
	}
	for _, ct := range DefaultInlineTypes() {
		s.inline[ct] = true
	}
	for _, opt := range opts {
		if err := opt(s); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// WithKeyPrefix prefixes generated keys (and only generated ones) with a
// validated path, so an application sharing a root or bucket with another
// can keep its generated objects in its own subtree. An
// application-supplied key always wins over the prefix, per the
// key-ownership rule.
func WithKeyPrefix(prefix string) Option {
	return func(s *Service) error {
		if err := ValidateKey(prefix); err != nil {
			return fmt.Errorf("blob: WithKeyPrefix: %w", err)
		}
		s.keyPrefix = prefix
		return nil
	}
}

// WithMaxFileBytes sets the per-file cap enforced mid-stream. It must
// stay within the application's request-body limit: the global
// MaxBodyBytes middleware caps the request before this handler runs, so
// a file between the two limits never arrives here at all — configure
// the app's body limit for the upload route first, then this cap inside
// it.
func WithMaxFileBytes(n int64) Option {
	return func(s *Service) error {
		if n <= 0 {
			return fmt.Errorf("blob: WithMaxFileBytes: must be positive, got %d", n)
		}
		s.maxFileBytes = n
		return nil
	}
}

// WithMaxFiles caps how many file parts one request may carry.
func WithMaxFiles(n int) Option {
	return func(s *Service) error {
		if n <= 0 {
			return fmt.Errorf("blob: WithMaxFiles: must be positive, got %d", n)
		}
		s.maxFiles = n
		return nil
	}
}

// WithFieldMemory caps how many bytes of non-file form fields one request
// may accumulate across all fields.
func WithFieldMemory(n int64) Option {
	return func(s *Service) error {
		if n <= 0 {
			return fmt.Errorf("blob: WithFieldMemory: must be positive, got %d", n)
		}
		s.fieldMemory = n
		return nil
	}
}

// WithKeyFunc installs the key policy for uploaded files. Without it
// every uploaded file gets a generated key.
func WithKeyFunc(f KeyFunc) Option {
	return func(s *Service) error {
		if f == nil {
			return errors.New("blob: WithKeyFunc: nil")
		}
		s.keyFor = f
		return nil
	}
}

// WithDone installs the success renderer. Without it PutHandler answers
// 500 with a logged "no Done configured" — the absence is a wiring bug in
// the application, and a silent success with no response body would hide
// it inside someone's form submission.
func WithDone(f DoneFunc) Option {
	return func(s *Service) error {
		if f == nil {
			return errors.New("blob: WithDone: nil")
		}
		s.done = f
		return nil
	}
}

// WithServeKey replaces the request-to-key extraction of ServeHandler,
// which the default (the path below the mount point) cannot cover for
// applications routing with a path parameter.
func WithServeKey(f func(*http.Request) string) Option {
	return func(s *Service) error {
		if f == nil {
			return errors.New("blob: WithServeKey: nil")
		}
		s.serveKey = f
		return nil
	}
}

// WithInlineTypes replaces the inline-rendering allowlist wholesale.
// Passing nothing means nothing renders inline and every object downloads
// as an attachment, which is the strictest posture and sometimes the
// right one. Arguments are compared without media parameters, so
// "text/plain; charset=utf-8" is covered by "text/plain".
func WithInlineTypes(types ...string) Option {
	return func(s *Service) error {
		m := make(map[string]bool, len(types))
		for _, t := range types {
			t = strings.ToLower(strings.TrimSpace(t))
			if t == "" {
				return errors.New("blob: WithInlineTypes: empty type")
			}
			m[t] = true
		}
		s.inline = m
		return nil
	}
}

// WithLogger sends the handler's failure and rollback logs to l. Without
// it slog.Default is used, which is correct for any application that has
// configured the process logger.
func WithLogger(l *slog.Logger) Option {
	return func(s *Service) error {
		if l == nil {
			return errors.New("blob: WithLogger: nil")
		}
		s.log = l
		return nil
	}
}

// TrailedKey returns a ServeKey extractor for a handler mounted at
// mountPath: everything below the mount point becomes the key.
//
// It is the extractor for the common `a.Mount("/uploads", ...)` shape.
// Applications routing with a wildcard parameter should extract the
// parameter themselves instead, since after routing that is the only
// thing which knows where the key began.
func TrailedKey(mountPath string) func(*http.Request) string {
	prefix := strings.TrimSuffix(mountPath, "/") + "/"
	return func(r *http.Request) string {
		return strings.TrimPrefix(r.URL.Path, prefix)
	}
}

// Presigner returns the Store's presign capability, or reports that this
// store cannot sign URLs.
//
// The capability is exposed through the Service rather than by asserting
// on the store directly only so the check reads in one place; there is no
// policy in here for the Service to apply — signed URLs are the
// application's to mint, cache, and revoke-by-expiry.
func (s *Service) Presigner() (Presigner, bool) {
	p, ok := s.store.(Presigner)
	return p, ok
}
