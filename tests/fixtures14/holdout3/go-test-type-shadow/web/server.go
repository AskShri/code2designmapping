package web

import (
	"net/http"

	"example.com/app/core"
	"github.com/gorilla/mux"
)

type Server struct {
	router      *mux.Router
	ItemService core.ItemService
}

func NewServer() *Server {
	s := &Server{router: mux.NewRouter()}
	s.router.HandleFunc("/items", s.handleItems).Methods("GET")
	return s
}

func (s *Server) handleItems(w http.ResponseWriter, r *http.Request) {
	items, err := s.ItemService.FindItems(r.Context())
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Write([]byte(items[0]))
}

func (s *Server) Open() error {
	return http.ListenAndServe(":8080", s.router)
}
