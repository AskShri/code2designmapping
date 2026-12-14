package server

import (
	"net/http"

	"example.com/app"
)

type Server struct {
	Store app.Store
	mux   *http.ServeMux
}

func New(s app.Store) *Server {
	srv := &Server{Store: s, mux: http.NewServeMux()}
	srv.mux.HandleFunc("/items", srv.items)
	return srv
}

func (s *Server) items(w http.ResponseWriter, r *http.Request) {
	s.Store.Items(r.Context())
}

func (s *Server) Run() { http.ListenAndServe(":8080", s.mux) }
