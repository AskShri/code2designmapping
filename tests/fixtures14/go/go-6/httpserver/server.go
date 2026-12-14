package httpserver

import "net/http"

type Server struct{ mux *http.ServeMux }

func New() *Server { return &Server{mux: http.NewServeMux()} }

func (s *Server) Start(addr string) error { return http.ListenAndServe(addr, s.mux) }
