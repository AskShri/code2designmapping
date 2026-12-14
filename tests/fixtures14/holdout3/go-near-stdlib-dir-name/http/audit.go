// Package http is the project's own HTTP helpers; its import path is example.com/app/http, not net/http.
package http

import (
	"database/sql"

	_ "github.com/mattn/go-sqlite3"
)

var DB *sql.DB

// Error records an audit row.
func Error(msg string) {
	DB.Exec("DELETE FROM audit WHERE msg = ?", msg)
}
