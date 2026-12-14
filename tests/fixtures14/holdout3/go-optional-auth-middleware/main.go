package main

import (
	"context"
	"database/sql"
	"net/http"

	"github.com/gorilla/mux"
	_ "github.com/mattn/go-sqlite3"
)

var db *sql.DB

type ctxKey int

// authenticate loads the user when a session cookie is present. It never rejects a request.
func authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("session"); err == nil {
			var id int
			if db.QueryRowContext(r.Context(), "SELECT id FROM users WHERE token = ?", c.Value).Scan(&id) == nil {
				r = r.WithContext(context.WithValue(r.Context(), ctxKey(0), id))
			}
		}
		next.ServeHTTP(w, r)
	})
}

// requireAuth rejects requests without a loaded user.
func requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Context().Value(ctxKey(0)) == nil {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func main() {
	db, _ = sql.Open("sqlite3", "app.db")
	root := mux.NewRouter()
	router := root.PathPrefix("/").Subrouter()
	router.Use(authenticate)
	router.HandleFunc("/", home).Methods("GET")
	{
		r := router.PathPrefix("/").Subrouter()
		r.Use(requireAuth)
		r.HandleFunc("/settings", settings).Methods("GET")
	}
	http.ListenAndServe(":8080", root)
}

func home(w http.ResponseWriter, r *http.Request)     { w.Write([]byte("home")) }
func settings(w http.ResponseWriter, r *http.Request) { w.Write([]byte("settings")) }
