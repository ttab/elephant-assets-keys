// Package schema holds this module's own tern migrations, embedded so that
// a test — or an application that runs migrations from an embedded
// filesystem — can apply them from wherever it runs.
//
// A service does not import this package to get the table created. It
// vendors the migration into its own ./schema with `mage sql:vendor`, since
// neither `mage sql:migrate` nor elephant-platform's `setup db migrate`
// looks inside a dependency for a migration:
//
//	mage sql:vendorAdd github.com/ttab/elephant-assets-keys schema
//	mage sql:vendor
package schema

import "embed"

// Migrations holds the migrations that build the table PostgresStore reads
// and writes. Nothing in this module applies them: a migration turns every
// restart, scale-up and rollback into a schema change, so it is a deliberate
// step the application takes.
//
//go:embed *.sql
var Migrations embed.FS
