package main

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"

	"github.com/the-maldridge/webapp/blob/catalog"
	"github.com/the-maldridge/webapp/db"
	"github.com/the-maldridge/webapp/webapptest"
)

// TestAttachmentRoundTrip walks the whole attachment demo once: upload a
// file through a task's attach route, find the catalog row it left behind,
// serve the bytes back to the owner with the sniffed type and nosniff, see
// the file named on the editor page, and confirm the same URL is a 404 for
// somebody else who holds the same permissions.
//
// That single path is the integration the blob packages exist for: store,
// catalog, service, ownership, and CSRF working through the same handler
// chain a browser uses.
func TestAttachmentRoundTrip(t *testing.T) {
	a := app(t)
	signInFor(t, a, "ada", "TASKS:VIEW", "TASKS:EDIT")
	insertTask(t, a, "ada", "file target")

	id := idFromPath(taskID(t, a, "ada"))
	editPath := "/ui/task/" + id + "/edit"
	attachPath := "/ui/task/" + id + "/attach"

	resp := a.Get(editPath)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s = %d: %s", editPath, resp.StatusCode, tail(webapptest.Body(t, resp)))
	}
	if page := webapptest.Body(t, resp); !strings.Contains(page, `enctype="multipart/form-data"`) {
		t.Errorf("the edit page has no upload form:\n%s", tail(page))
	}

	// The browser half of the CSRF handshake: the token rides in the form
	// the way the rendered hidden input puts it there, not in a header.
	// That means the auth middleware has parsed and consumed the multipart
	// body before the upload handler sees it, which is the arrangement the
	// real form works under and the one this test exists to pin.
	const content = "attached bytes\n"
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if err := mw.WriteField("csrf_token", a.CSRFToken()); err != nil {
		t.Fatalf("write csrf field: %v", err)
	}
	fw, err := mw.CreateFormFile("attachment", "hello.txt")
	if err != nil {
		t.Fatalf("create file part: %v", err)
	}
	if _, err := fw.Write([]byte(content)); err != nil {
		t.Fatalf("write file part: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart writer: %v", err)
	}

	req, err := http.NewRequest(http.MethodPost, attachPath, bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("build attach request: %v", err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp = a.Do(req)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST %s = %d, want 303: %s", attachPath, resp.StatusCode, tail(webapptest.Body(t, resp)))
	}
	if got := resp.Header.Get("Location"); got != editPath {
		t.Errorf("attach redirected to %q, want %q", got, editPath)
	}

	// The row is the proof the write happened, in the place the listing
	// reads from. The key is generated, so the test matches the prefix the
	// route builds and reads whatever suffix the generator chose.
	rows, err := db.G[catalog.Blob](a.DB).
		Where("key LIKE ?", "attachments/"+id+"/%").
		Find(context.Background())
	if err != nil {
		t.Fatalf("read catalog rows: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("catalog holds %d rows for task %s, want 1", len(rows), id)
	}
	row := rows[0]
	if row.Filename != "hello.txt" {
		t.Errorf("catalog filename = %q, want hello.txt", row.Filename)
	}
	if row.Size != int64(len(content)) {
		t.Errorf("catalog size = %d, want %d", row.Size, len(content))
	}
	if row.ContentType != "text/plain; charset=utf-8" {
		t.Errorf("catalog content type = %q, want the sniffed type", row.ContentType)
	}

	fileURL := "/ui/task/attachments/" + row.Key
	resp = a.Get(fileURL)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s = %d: %s", fileURL, resp.StatusCode, tail(webapptest.Body(t, resp)))
	}
	if got := webapptest.Body(t, resp); got != content {
		t.Errorf("served body = %q, want %q", got, content)
	}
	if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "text/plain") {
		t.Errorf("served Content-Type = %q, want text/plain", got)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("served without nosniff")
	}

	// The editor page listing reads the catalog row, which is the only
	// place the browser's original filename survived; matching on it
	// proves the list is not a directory guess.
	if page := webapptest.Body(t, a.Get(editPath)); !strings.Contains(page, "hello.txt") {
		t.Error("the edit page does not list the attachment")
	}

	// Somebody else with the same grants and the exact URL is still a
	// stranger, and the answer is the same 404 a nonexistent task gets.
	signInFor(t, a, "bob", "TASKS:VIEW", "TASKS:EDIT")
	if resp := a.Get(fileURL); resp.StatusCode != http.StatusNotFound {
		t.Errorf("stranger GET %s = %d, want 404: %s", fileURL, resp.StatusCode, tail(webapptest.Body(t, resp)))
	}
}
