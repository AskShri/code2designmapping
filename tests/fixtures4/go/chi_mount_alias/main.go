package main

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

func requireAuth(next http.Handler) http.Handler { return next }
func h(w http.ResponseWriter, r *http.Request)    {}

func adminRouter() chi.Router {
	ar := chi.NewRouter()
	ar.Get("/users", h)
	return ar
}

func main() {
	r := chi.NewRouter()
	sub := adminRouter()
	r.With(requireAuth).Mount("/admin", sub)
	r.Group(func(g chi.Router) {
		g.Use(requireAuth)
		g.Mount("/admin2", otherRouter())
	})
	r.Get("/ping", h)
	http.ListenAndServe(":80", r)
}

func otherRouter() chi.Router {
	or2 := chi.NewRouter()
	or2.Get("/things", h)
	return or2
}
