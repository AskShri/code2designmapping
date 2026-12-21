package auth

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

type Resource struct{}

func NewResource() *Resource { return &Resource{} }

func (rs *Resource) Router() *chi.Mux {
	r := chi.NewRouter()
	r.Post("/login", rs.login)
	return r
}

func (rs *Resource) login(w http.ResponseWriter, r *http.Request) {}
