package main

import (
	"net/http"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

func main() {
	r := chi.NewRouter()
	r.Route("/admin", func(r chi.Router) {
		r.Mount("/debug", middleware.Profiler())
	})
	http.ListenAndServe(":8080", r)
}
