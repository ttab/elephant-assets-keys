package keys

import (
	"testing"

	"github.com/ttab/mage/libschema"
)

// TestSchemaMatchesTheMigrations keeps the two copies of this module's DDL in
// step. The migrations in schema/ are the source: they are what a consuming
// service vendors into its own ./schema, because neither `mage sql:migrate`
// nor elephant-platform's `setup db migrate` looks inside a dependency for a
// migration. schema.sql is what sqlc reads, and it is generated from them.
func TestSchemaMatchesTheMigrations(t *testing.T) {
	err := libschema.CheckFlattened("schema", "schema.sql")
	if err != nil {
		t.Fatalf("run `mage sql:librarySchema schema schema.sql`: %v", err)
	}
}
