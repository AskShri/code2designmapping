package main

import (
	"database/sql"
	"net/http"

	_ "github.com/mattn/go-sqlite3"
)

var db *sql.DB

func listUsers(w http.ResponseWriter, r *http.Request) {
	rows, err := db.QueryContext(r.Context(), `
		SELECT id, name
		FROM users
		ORDER BY id ASC
	`)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	defer rows.Close()
}

func addValue(w http.ResponseWriter, r *http.Request) {
	if _, err := db.ExecContext(r.Context(), `
		INSERT INTO point_values (point_id, value)
		VALUES (?, ?)
	`, 1, 2); err != nil {
		http.Error(w, err.Error(), 500)
	}
}

func main() {
	db, _ = sql.Open("sqlite3", "app.db")
	mux := http.NewServeMux()
	mux.HandleFunc("/users", listUsers)
	mux.HandleFunc("/values", addValue)
	http.ListenAndServe(":8080", mux)
}
