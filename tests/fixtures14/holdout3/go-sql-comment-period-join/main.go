package main

import (
	"database/sql"
	"net/http"

	_ "github.com/mattn/go-sqlite3"
)

var db *sql.DB

func deleteUser(w http.ResponseWriter, r *http.Request) {
	// Remove row from database.
	if _, err := db.ExecContext(r.Context(), `DELETE FROM users WHERE id = ?`, 1); err != nil {
		http.Error(w, err.Error(), 500)
	}
}

func deleteTeam(w http.ResponseWriter, r *http.Request) {
	// Remove row from database
	if _, err := db.ExecContext(r.Context(), `DELETE FROM teams WHERE id = ?`, 1); err != nil {
		http.Error(w, err.Error(), 500)
	}
}

func main() {
	db, _ = sql.Open("sqlite3", "app.db")
	mux := http.NewServeMux()
	mux.HandleFunc("/users/delete", deleteUser)
	mux.HandleFunc("/teams/delete", deleteTeam)
	http.ListenAndServe(":8080", mux)
}
