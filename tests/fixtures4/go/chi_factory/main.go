package main

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"example.com/chiapp/auth"
)

func main() {
	r := chi.NewRouter()
	res := auth.NewResource()
	r.Mount("/auth", res.Router())
	http.ListenAndServe(":3000", r)
}
