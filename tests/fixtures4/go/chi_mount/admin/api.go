package admin

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

type API struct{}

func NewAPI() *API { return &API{} }

func (a *API) Router() *chi.Mux {
	r := chi.NewRouter()
	r.Get("/", a.index)
	r.Delete("/users/{id}", a.deleteUser)
	return r
}

func (a *API) index(w http.ResponseWriter, r *http.Request)      {}
func (a *API) deleteUser(w http.ResponseWriter, r *http.Request) {}
