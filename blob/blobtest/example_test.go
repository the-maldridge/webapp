package blobtest_test

import (
	"testing"

	"github.com/the-maldridge/webapp/blob"
	"github.com/the-maldridge/webapp/blob/blobtest"
)

// Example shows a backend's own test suite running the shared contract:
// construct the store any way the backend needs, then hand it to the
// runner, which asserts every rule the blob.Store contract promises.
func Example() {
	// In a backend's TestStore (t *testing.T):
	//
	//	store := newMyStore(t)
	//	blobtest.RunStoreContract(t, "mystore", store)
	var _ func(*testing.T, string, blob.Store) = blobtest.RunStoreContract
}
