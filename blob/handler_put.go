package blob

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"mime/multipart"
	"net/http"
	"sort"
)

// PutHandler returns the handler that accepts a multipart/form-data POST
// and stores each file part it carries.
//
// The flow is streaming and single-pass: each part is copied straight
// into the Store under a size cap, with the digest and the content type
// derived in flight. The handler never calls ParseMultipartForm itself —
// its in-memory buffer plus os.TempDir spill is exactly the behavior an
// upload path running at thirty-megabyte default limits wants to avoid,
// and its spill location is not the blob root's filesystem, so the
// two-step "spool then move" the hand-rolled path gets for free would
// become a cross-filesystem copy. The framework's CSRF check leaves the
// body to this handler: it reads only the leading token field and replays
// those bytes. When other middleware has already parsed the body, the
// handler works from the parsed parts instead, with the ordering caveat
// documented at that branch.
//
// The application's default body limit is small; raise it for the upload
// route alone with webapp.WithRouteBodyLimit.
//
// The request contract, which is the same one S3 POST forms impose:
//
//   - exactly the semantics of a plain HTML form POST; no JS required
//   - text fields are visible to KeyFunc only if they precede the file
//     part they influence (browser DOM order), and a missing field is a
//     loud 400, never a silent fallback
//   - a file input the visitor left unselected arrives as an empty part
//     and is skipped, because browsers submit one; a request that ends
//     with zero files stored is a 400
//
// On failure after any part has already been stored, the handler deletes
// what this request committed on a best-effort basis before answering:
// not a transaction — an object store offers none — but "this request's
// objects are gone unless the delete itself failed, which is logged".
//
// Requests arrive POST-only, so the application's CSRF middleware (which
// gates POSTs) covers this handler by construction when installed.
func (s *Service) PutHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mt != "multipart/form-data" {
			http.Error(w, "expected multipart/form-data", http.StatusBadRequest)
			return
		}

		var (
			fields    = Fields{}
			results   []*Result
			committed []string
			fileSeen  int
			fieldLen  int64
		)

		// rollback removes what this request already stored. Deleting
		// twice on a partial failure is harmless (a missing key just
		// reports fs.ErrNotExist, which is dropped here), and a failed
		// delete is logged with the key: the honest residual of "no
		// transaction spans an object store" is a leak an operator can
		// see, not one buried in a return value.
		rollback := func() {
			for i := len(committed) - 1; i >= 0; i-- {
				if err := s.store.Delete(r.Context(), committed[i]); err != nil && !errors.Is(err, fs.ErrNotExist) {
					s.log.Error("blob: rollback could not delete stored object",
						"key", committed[i], "err", err)
				}
			}
		}
		fail := func(status int, msg string) {
			rollback()
			http.Error(w, msg, status)
		}

		// storeOne is the shared half of both source modes: decide the
		// key, stream into the Store under the size cap, and record the
		// result. A non-zero status return means the caller must fail the
		// request with that status and message.
		storeOne := func(field, filename, declared string, src io.Reader) (int, string) {
			if fileSeen >= s.maxFiles {
				return http.StatusBadRequest, "too many files"
			}
			part := Part{FieldName: field, Filename: filename, Index: fileSeen}
			fileSeen++

			key, err := s.keyForUpload(part, fields)
			if err != nil {
				var keyErr *keyProblem
				if errors.As(err, &keyErr) {
					return keyErr.status, keyErr.msg
				}
				return http.StatusBadRequest, err.Error()
			}

			info, err := s.store.Put(r.Context(), key,
				newLimited(src, s.maxFileBytes),
				PutOptions{Filename: filename, DeclaredType: declared})
			if err != nil {
				switch {
				case errors.Is(err, ErrTooLarge):
					s.log.Warn("blob: rejected oversized upload",
						"key", key, "limit", s.maxFileBytes, "field", part.FieldName)
					return http.StatusRequestEntityTooLarge, "file exceeds the size limit"
				case errors.Is(err, ErrKeyInvalid):
					return http.StatusBadRequest, "invalid upload key"
				default:
					s.log.Error("blob: store put failed", "key", key, "err", err)
					return http.StatusInternalServerError, "could not store file"
				}
			}
			committed = append(committed, key)
			results = append(results, &Result{Info: info, FieldName: part.FieldName})
			return 0, ""
		}

		if r.MultipartForm != nil {
			// Someone else's middleware has already parsed the body:
			// r.Body is spent and the parts live in MultipartForm,
			// spooled to memory and tempfile. The upload still runs its
			// full policy from there, but the buffering streaming would
			// have avoided already happened in somebody else's tempfile.
			// (The framework's CSRF check does not do this; it reads the
			// leading token field and replays it.)
			//
			// The parse lost the wire order, so every text field is
			// visible to every file part here, and iteration is sorted by
			// field name so Part.Index is the same for the same request
			// twice over.
			if err := fieldsFromParsed(r.MultipartForm, fields, s.fieldMemory); err != nil {
				fail(http.StatusBadRequest, err.Error())
				return
			}
			names := make([]string, 0, len(r.MultipartForm.File))
			for name := range r.MultipartForm.File {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				for _, fh := range r.MultipartForm.File[name] {
					f, err := fh.Open()
					if err != nil {
						fail(http.StatusBadRequest, "could not read uploaded file")
						return
					}
					status, msg := storeOne(name, fh.Filename, fh.Header.Get("Content-Type"), f)
					f.Close()
					if status != 0 {
						fail(status, msg)
						return
					}
				}
			}
		} else {
			mr := multipart.NewReader(r.Body, params["boundary"])
			for {
				p, err := mr.NextPart()
				if err == io.EOF {
					break
				}
				if err != nil {
					fail(http.StatusBadRequest, "malformed multipart body")
					return
				}

				if p.FileName() == "" {
					// A text field — or an unselected file input, which
					// browsers send as a part with an empty filename and
					// no content. Both accumulate nothing harmful; only
					// the text branch pays for the read.
					if p.FormName() == "" {
						p.Close()
						continue
					}
					budget := s.fieldMemory - fieldLen
					if budget <= 0 {
						p.Close()
						fail(http.StatusBadRequest, "form fields exceed the allowed size")
						return
					}
					var buf bytes.Buffer
					n, err := io.Copy(&buf, io.LimitReader(p, budget+1))
					p.Close()
					if err != nil {
						fail(http.StatusBadRequest, "malformed multipart body")
						return
					}
					if n > budget {
						fail(http.StatusBadRequest, "form fields exceed the allowed size")
						return
					}
					fieldLen += n
					fields[p.FormName()] = append(fields[p.FormName()], buf.String())
					continue
				}

				status, msg := storeOne(p.FormName(), p.FileName(), p.Header.Get("Content-Type"), p)
				p.Close()
				if status != 0 {
					fail(status, msg)
					return
				}
			}
		}

		if len(results) == 0 {
			// Zero stored files is a form problem, not a system problem:
			// answering 200 here would let "the file input was named
			// wrong" and "the visitor forgot to attach" look like
			// success in every log except the one that matters.
			fail(http.StatusBadRequest, "no file uploaded")
			return
		}

		if s.done == nil {
			// Wiring bug in the application, surfaced where it bites:
			// the objects are stored (deleting them behind the user's
			// back would be worse), and the 500 plus this log line point
			// straight at the missing WithDone.
			s.log.Error("blob: PutHandler invoked with no Done configured")
			http.Error(w, "upload completed but the application is misconfigured",
				http.StatusInternalServerError)
			return
		}
		s.done(w, r, results)
	})
}

// fieldsFromParsed copies the text values of an already-parsed
// MultipartForm into fields, enforcing the same fieldMemory budget the
// streaming path applies. The values are already in memory by the time we
// get them — the parse that produced them was someone else's decision —
// but the budget is the handler's own policy and holds either way.
func fieldsFromParsed(mf *multipart.Form, fields Fields, budget int64) error {
	var used int64
	for name, values := range mf.Value {
		for _, v := range values {
			used += int64(len(v))
			if used > budget {
				return errors.New("form fields exceed the allowed size")
			}
			fields[name] = append(fields[name], v)
		}
	}
	return nil
}

// keyForUpload runs the key policy for one part: the application's
// KeyFunc if installed, with validation applied to whatever it produces,
// and generation as the documented fallback for an empty result or no
// policy at all.
func (s *Service) keyForUpload(p Part, fields Fields) (string, error) {
	if s.keyFor != nil {
		key, err := s.keyFor(p, fields)
		if err != nil {
			return "", err
		}
		if key == "" {
			return GenerateKey(s.keyPrefix)
		}
		if verr := ValidateKey(key); verr != nil {
			return "", &keyProblem{status: http.StatusBadRequest, msg: "upload key rejected: " + verr.Error()}
		}
		return key, nil
	}
	return GenerateKey(s.keyPrefix)
}

// keyProblem lets a KeyFunc report a user-facing refusal (a required
// field was missing, a name the application forbids) with a status of its
// choosing instead of being collapsed into a generic 400 whose message is
// the error's Go text.
type keyProblem struct {
	status int
	msg    string
}

func (k *keyProblem) Error() string { return k.msg }

// Problem reports a refusal with an explicit HTTP status for PutHandler
// to pass through. The zero-value defaults to 400.
func Problem(status int, format string, args ...any) error {
	if status == 0 {
		status = http.StatusBadRequest
	}
	return &keyProblem{status: status, msg: http.StatusText(status) + ": " + fmt.Sprintf(format, args...)}
}
