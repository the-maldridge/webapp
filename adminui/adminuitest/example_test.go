package adminuitest_test

import (
	"testing"

	"github.com/the-maldridge/webapp/adminui/adminuitest"
)

// A theme that replaces adminui pages calls Check from its own tests, under the
// name it registers.
func ExampleCheck() {
	var t *testing.T

	adminuitest.Check(t, "mytheme")
}
