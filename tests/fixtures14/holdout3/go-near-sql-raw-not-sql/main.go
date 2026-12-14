package main

import (
	"database/sql"
	"log"
	"net/http"

	_ "github.com/mattn/go-sqlite3"
)

var db *sql.DB

func menu(w http.ResponseWriter, r *http.Request) {
	// Print the menu.
	log.Printf(`
		select from the menu
		update your choice
	`)
	// db.ExecContext(r.Context(), `DELETE FROM teams`)
	// Load the user (
	row := db.QueryRowContext(r.Context(), "SELECT name FROM users WHERE id = ?", 1)
	_ = row
}

func main() {
	db, _ = sql.Open("sqlite3", "app.db")
	mux := http.NewServeMux()
	mux.HandleFunc("/menu", menu)
	http.ListenAndServe(":8080", mux)
}
