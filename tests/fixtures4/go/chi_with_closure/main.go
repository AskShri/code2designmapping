package main

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

func main() {
	r := chi.NewRouter()
	r.With(AuthMiddleware).Route("/admin", func(adm chi.Router) {
		adm.Get("/users", h)
	})
	r.With(RequireAdmin).Group(func(r chi.Router) {
		r.Post("/purge", h)
	})
	r.Route("/api", func(api chi.Router) {
		api.Group(func(p chi.Router) {
			p.Get("/brace", func(w http.ResponseWriter, req *http.Request) { w.Write([]byte("{")) })
		})
		api.Get("/info", h)
	})
	r.Route("/named", namedRoutes)
	r.Get("/ping", h)
	http.ListenAndServe(":8080", r)
}

func AuthMiddleware(next http.Handler) http.Handler { return next }
func RequireAdmin(next http.Handler) http.Handler   { return next }
func h(w http.ResponseWriter, r *http.Request)      {}

func namedRoutes(r chi.Router) {
	r.Get("/users", h)
}
