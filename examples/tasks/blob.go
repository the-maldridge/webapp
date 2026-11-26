package main

import (
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/the-maldridge/webapp"
	"github.com/the-maldridge/webapp/blob"
	"github.com/the-maldridge/webapp/blob/catalog"
)

// Attachments are the example's demonstration of webapp/blob: files stored
// through the blob service, cataloged in the database by the decorator, and
// served back through a route that checks ownership from the key itself.

// EnvBlobDir names the directory the attachment files live in. The default
// sits under the working directory because an example run from a checkout
// should leave its litter where the checkout can see it, and tests point
// this variable at a temporary directory to leave none.
const EnvBlobDir = "TASKS_BLOB_DIR"

// maxAttachmentBytes is the module's own cap per uploaded file. It is not
// the framework's request-body limit: that one (webapp.DefaultMaxBodyBytes
// unless configured) sits in front of every POST and must be raised for the
// upload route to receive anything this large in the first place.
const maxAttachmentBytes int64 = 5 << 20

// attachmentDir is the key prefix every attachment lives under, which is
// both the catalog's listing filter and the serve route's namespace check.
const attachmentDir = "attachments"

// blobDir reads the storage directory from the environment.
func blobDir() string {
	if dir := strings.TrimSpace(os.Getenv(EnvBlobDir)); dir != "" {
		return dir
	}
	return "blobstore"
}

// attachSubmit stores the files of a multipart submission under the task the
// path names.
//
// The key comes from the path and never from the form. A hidden field naming
// the task would have to be trusted, and a trusted field is one that can be
// rewritten to point at somebody else's row; the {id} parameter has already
// passed through claim, the same ownership decision every other route here
// makes. Building a Service per request is cheap — options validate and
// nothing else happens — and it is what lets the key function close over
// the claimed task instead of asking the client for the answer.
func (m *tasks) attachSubmit(w http.ResponseWriter, r *http.Request) error {
	task, err := m.claim(r)
	if err != nil {
		return err
	}

	svc, err := blob.NewService(m.blobs,
		blob.WithKeyFunc(func(blob.Part, blob.Fields) (string, error) {
			return blob.GenerateKey(fmt.Sprintf("%s/%d", attachmentDir, task.ID))
		}),
		blob.WithMaxFileBytes(maxAttachmentBytes),
		blob.WithDone(func(w2 http.ResponseWriter, r2 *http.Request, _ []*blob.Result) {
			m.app.SeeOther(w2, r2, m.editURL(task))
		}),
	)
	if err != nil {
		return err
	}
	svc.PutHandler().ServeHTTP(w, r)
	return nil
}

// serveAttachment streams one attachment after deciding ownership from the
// key itself.
//
// The blob ServeHandler serves any key it is handed and asks nothing about
// who is asking, by design — so the gate is here: the key names its task,
// the task goes through claimByID like everything else, and a stranger
// gets the same 404 claim gives for a row that is not theirs. The prefix
// check keeps a key from another namespace out even for a caller who owns
// every task in the database.
func (m *tasks) serveAttachment(w http.ResponseWriter, r *http.Request) error {
	key := strings.TrimPrefix(webapp.URLParam(r, "*"), "/")
	if !strings.HasPrefix(key, attachmentDir+"/") {
		return webapp.ErrNotFound
	}
	idText, _, found := strings.Cut(strings.TrimPrefix(key, attachmentDir+"/"), "/")
	if !found {
		return webapp.ErrNotFound
	}
	id, err := strconv.ParseUint(idText, 10, 64)
	if err != nil {
		return webapp.ErrNotFound
	}
	if _, err := m.claimByID(r, id); err != nil {
		return err
	}

	svc, err := blob.NewService(m.blobs,
		blob.WithServeKey(func(*http.Request) string { return key }),
	)
	if err != nil {
		return err
	}
	svc.ServeHandler().ServeHTTP(w, r)
	return nil
}

// attachmentItem is one row of the attachment list with every decision the
// template might otherwise make already made, including the fallback label:
// the catalog row's Filename is whatever the uploader's browser claimed and
// may be empty, and an empty link is a bug the template should never have
// to know about.
type attachmentItem struct {
	Label string
	Href  string
	Size  int64
}

// attachments lists a task's files for its editor page.
func (m *tasks) attachments(r *http.Request, task *Task) ([]attachmentItem, error) {
	rows, _, err := m.blobs.Search(r.Context(), catalog.Query{
		KeyPrefix: fmt.Sprintf("%s/%d/", attachmentDir, task.ID),
		Size:      50,
	})
	if err != nil {
		return nil, err
	}
	items := make([]attachmentItem, 0, len(rows))
	for _, row := range rows {
		label := row.Filename
		if label == "" {
			label = row.Key
		}
		items = append(items, attachmentItem{
			Label: label,
			Href:  "/ui/task/attachments/" + row.Key,
			Size:  row.Size,
		})
	}
	return items, nil
}
