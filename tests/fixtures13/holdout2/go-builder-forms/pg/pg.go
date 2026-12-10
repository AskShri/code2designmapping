package pg

import (
	"database/sql"

	"github.com/Masterminds/squirrel"
)

// Postgres holds the pool and a statement builder.
type Postgres struct {
	Builder squirrel.StatementBuilderType
	Pool    *sql.DB
}
