package blob

import (
	"errors"
	"io"
	"io/fs"
	"net/http"
	"path"
	"strconv"
	"strings"
)

// ServeHandler returns the handler that streams stored objects back.
//
// It is identity-agnostic by design: the handler serves any key it is
// given, and who may ask is the middleware wrapped around it. That is a
// real consequence, not a footnote — mounting this handler at a public
// path publishes every key it can guess, and keys chosen by an
// application for convenience (a task number, an invoice ID) are
// guessable. The pairing the package expects: the application gates with
// RequireLogin/Guard (or resolves its own signed-token path into a key),
// then hands the request here.
//
// The serving policy, applied uniformly because it is exactly the policy
// applications get wrong when they hand-roll it:
//
//   - Content-Type is the sniffed (or pinned) type from Put, never the
//     type the uploader declared, and X-Content-Type-Options: nosniff is
//     always set, so a polyglot file cannot talk the browser into a new
//     type
//   - inline rendering is restricted to the configured allowlist
//     (DefaultInlineTypes unless replaced); everything else gets
//     Content-Disposition: attachment, which is what stops a user-uploaded
//     HTML or SVG page from executing on the application's origin
//   - the digest computed on the way in is the ETag, so conditional
//     requests answer 304 without transferring the body
//   - seekable backends (the filesystem always) go through
//     http.ServeContent, which adds Range requests — the thing scrubbing
//     a video needs — and correct HEAD handling from the standard library
//
// A key that does not parse as a key answers 404, not 400: the difference
// is interesting to an attacker walking the namespace and to nobody else.
func (s *Service) ServeHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		extract := s.serveKey
		if extract == nil {
			// The mount default: below the mount point the whole path is
			// the key. Applications routing with path parameters should
			// extract them via WithServeKey.
			extract = func(r *http.Request) string {
				return strings.TrimPrefix(r.URL.Path, "/")
			}
		}
		key := extract(r)

		if err := ValidateKey(key); err != nil {
			http.NotFound(w, r)
			return
		}

		obj, err := s.store.Get(r.Context(), key)
		switch {
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, ErrKeyInvalid):
			http.NotFound(w, r)
			return
		case err != nil:
			s.log.Error("blob: serve get failed", "key", key, "err", err)
			http.Error(w, "could not read file", http.StatusInternalServerError)
			return
		}
		defer obj.Close()

		ctype := obj.ContentType
		if ctype == "" {
			ctype = "application/octet-stream"
		}
		baseType, _, _ := strings.Cut(ctype, ";")
		inline := s.inline[strings.ToLower(strings.TrimSpace(baseType))]

		name := obj.Filename
		if name == "" {
			name = path.Base(key)
		}

		w.Header().Set("X-Content-Type-Options", "nosniff")
		if obj.SHA256 != "" {
			w.Header().Set("ETag", `"`+obj.SHA256+`"`)
		}
		w.Header().Set("Content-Disposition", disposition(name, inline))
		w.Header().Set("Content-Type", ctype)

		if seeker, ok := obj.ReadCloser.(io.ReadSeeker); ok {
			// ServeContent honors the ETag and Last-Modified already set,
			// negotiates If-Modified-Since/If-None-Match, answers 304 and
			// 416, and streams Range requests from the seeker — including
			// the "first 512 bytes sniff" path, which we preempt by
			// having set Content-Type.
			http.ServeContent(w, r, "", obj.Modified, seeker)
			return
		}

		// Non-seekable backend (a plain object-store stream): no Range
		// negotiation is possible, so the response is the whole body.
		// Callers who need scrubbing on such a backend are the intended
		// users of the Presigner capability.
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Length", strconv.FormatInt(obj.Size, 10))
			return
		}
		w.Header().Set("Content-Length", strconv.FormatInt(obj.Size, 10))
		w.WriteHeader(http.StatusOK)
		if _, err := io.Copy(w, obj); err != nil {
			// The client hanging up mid-download is normal traffic, not
			// a server failure; debug level keeps it out of the noise.
			s.log.Debug("blob: serve interrupted", "key", key, "err", err)
		}
	})
}

// disposition builds a Content-Disposition header per RFC 6266: an ASCII
// fallback filename plus the RFC 5987 UTF-8 form, so a non-ASCII original
// name survives intact on modern clients without mojibake on old ones.
func disposition(name string, inline bool) string {
	mode := "attachment"
	if inline {
		mode = "inline"
	}
	// The fallback form has to survive the worst input a browser can be
	// talked into sending: quotes and semicolons could terminate the
	// parameter early, CR/LF could inject a header, and control
	// characters are not printable anywhere. Every byte that is not
	// printable ASCII, or is one of the delimiters, becomes an underscore.
	var ascii []rune
	for _, c := range []byte(name) {
		if c >= 0x20 && c < 0x7f && c != '"' && c != ';' && c != '\\' {
			ascii = append(ascii, rune(c))
		} else {
			ascii = append(ascii, '_')
		}
	}
	return mode + `; filename="` + string(ascii) + `"; filename*=UTF-8''` + rfc5987Encode(name)
}

// rfc5987Encode percent-encodes per RFC 5987's attr-char rule, which is
// what both the filename* parameter and the S3 user-metadata values this
// package writes (in the sibling backend) require.
func rfc5987Encode(s string) string {
	const upperhex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isAttrChar(c) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(upperhex[c>>4])
		b.WriteByte(upperhex[c&0x0f])
	}
	return b.String()
}

func isAttrChar(c byte) bool {
	switch {
	case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		return true
	}
	return strings.IndexByte("!#$&+-.^_`|~", c) >= 0
}
