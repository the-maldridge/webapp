// Package catalog adds a database inventory to a blob.Store.
//
// The catalog is a decorator: it wraps any blob.Store and keeps a row
// per object in the application's database, so the objects become
// queryable ("everything this user uploaded last week", "every PDF over
// ten megabytes") without the storage backend acquiring SQL knowledge.
// The wrapped Store answers the bytes; the catalog answers questions
// about them. A Catalog is itself a blob.Store, so handing it to
// blob.NewService in place of the raw backend is the whole integration.
//
// # Consistency
//
// A file store and a database do not share a transaction, so the catalog
// cannot promise atomicity across both. It promises something weaker
// that is actually enforceable: the two are always convergent, and every
// window of divergence fails in the safe direction.
//
// Put (the default, no-overwrite mode) inserts the row before writing
// the object, and the row's unique index is the arbiter of ownership of
// a key. Two concurrent uploads of the same key therefore produce one
// winner and one blob.ErrKeyExists, with no race window where both
// write bytes. If the object write then fails, the row is removed, so a
// failed Put leaves neither an object nor a row. The intermediate state
// — a row whose object does not exist yet — is invisible from the
// outside: Get and Stat consult the underlying store first and report
// fs.ErrNotExist while the bytes are not there, and Reconcile cleans up
// rows abandoned by a crashed process.
//
// Delete removes the object before the row. The dangerous direction is
// an unlisted object — one nobody can find any more but which still
// occupies storage — so the safe direction is a listed ghost: a row
// whose bytes are gone, which reads as fs.ErrNotExist until Reconcile
// removes it. Every crash point is either invisible or a visible 404
// with a repair command; none of them is orphaned storage nobody knows
// about.
//
// # Registration
//
// A Catalog satisfies the webapp.Component shape (it has Models) and the
// application can pass it to WithComponent or RegisterComponent so the
// blob_objects table migrates with everything else. It imports webapp/db
// but never webapp itself, keeping the dependency direction inward.
package catalog
