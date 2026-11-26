package catalog_test

import (
	"context"
	"fmt"
	"log"
	"strings"

	"github.com/the-maldridge/webapp/blob"
	"github.com/the-maldridge/webapp/blob/catalog"
	"github.com/the-maldridge/webapp/db"
)

// Example shows the whole integration: an FS backend, a database, and a
// Catalog standing between the application and both. It is compiled, not
// run — the paths and the database are not real.
func Example() {
	store, err := blob.NewFS("/var/lib/myapp/blobs")
	if err != nil {
		log.Fatal(err)
	}
	defer store.Close()

	d, err := db.New(
		db.WithDriver(db.DriverSQLite),
		db.WithPath("/var/lib/myapp/myapp.db"),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer d.Close()

	cats, err := catalog.New(store, d)
	if err != nil {
		log.Fatal(err)
	}

	// A Catalog is a blob.Store, so the upload and serve handlers need
	// no idea the inventory exists.
	var s blob.Store = cats
	info, err := s.Put(context.Background(), "avatars/42",
		strings.NewReader("bytes"),
		blob.PutOptions{Filename: "avatar.png"})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(info.Key, info.Size)

	// And it answers questions the plain store cannot.
	rows, total, err := cats.Search(context.Background(), catalog.Query{
		FilenameContains: "avatar",
	})
	if err != nil {
		log.Fatal(err)
	}
	for _, row := range rows {
		fmt.Println(row.Key, row.Filename)
	}
	fmt.Println(total)

	// Register it with the application like any other component and the
	// table migrates at boot; Reconcile belongs to a maintenance job.
	_ = cats.Models()
	report, err := cats.Reconcile(context.Background())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(report.Removed)
}
