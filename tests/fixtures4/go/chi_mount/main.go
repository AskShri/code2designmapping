package main

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"example.com/mountapp/admin"
)

func RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func healthz(w http.ResponseWriter, r *http.Request) {}

func main() {
	adminAPI := admin.NewAPI()
	r := chi.NewRouter()
	r.Group(func(r chi.Router) {
		r.Use(RequireAuth)
		r.Mount("/admin", adminAPI.Router())
	})
	r.Get("/healthz", healthz)
	http.ListenAndServe(":3000", r)
}
