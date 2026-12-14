package main

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

func unauthorized(w http.ResponseWriter) {
	w.WriteHeader(http.StatusUnauthorized)
}

// authenticateToken rejects requests without a valid bearer token through a helper.
func authenticateToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			unauthorized(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// authenticateUser rejects by writing a body and returning.
func authenticateUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := r.Cookie("sid"); err != nil {
			w.Write([]byte("login required"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func h(w http.ResponseWriter, r *http.Request) {}

func main() {
	r := chi.NewRouter()
	r.Group(func(g chi.Router) {
		g.Use(authenticateToken)
		g.Get("/a", h)
	})
	r.Group(func(g chi.Router) {
		g.Use(authenticateUser)
		g.Get("/b", h)
	})
	http.ListenAndServe(":8080", r)
}
