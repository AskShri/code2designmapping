package main

import (
	"context"
	"net/http"

	"github.com/go-chi/chi/v5"
)

type ctxKey int

// authenticate lets anonymous requests through: its only early return first hands the request to next.
func authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("sid")
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), ctxKey(0), c.Value))
		next.ServeHTTP(w, r)
	})
}

func h(w http.ResponseWriter, r *http.Request) {}

func main() {
	r := chi.NewRouter()
	r.Use(authenticate)
	r.Get("/home", h)
	http.ListenAndServe(":8080", r)
}
