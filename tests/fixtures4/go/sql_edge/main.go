package main

import (
	"database/sql"
	"net/http"

	_ "github.com/lib/pq"
)

var db *sql.DB

func main() {
	db, _ = sql.Open("postgres", "")
	http.HandleFunc("/a", a)
	http.HandleFunc("/b", b)
	http.HandleFunc("/c", c)
	http.ListenAndServe(":8080", nil)
}

// variable-held statement with a string bind argument (was found before; must still be found)
func a(w http.ResponseWriter, r *http.Request) {
	q := "UPDATE widgets SET name = $1"
	db.Exec(q, "x")
}

// variable-held statement, plain ctx (was found before)
func b(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	query := "SELECT id FROM gadgets WHERE id = $1"
	db.QueryRowContext(ctx, query, 1)
}

// non-SQL string through a Get must not invent a store access
func c(w http.ResponseWriter, r *http.Request) {
	m := map[string]string{}
	_ = m
	cache.Get(r.Context(), "user:1")
}
