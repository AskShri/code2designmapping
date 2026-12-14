package main

import (
	"net"
	"net/http"
	_ "net/http/pprof"
)

type Server struct {
	server *http.Server
	mux    *http.ServeMux
}

func NewServer() *Server {
	s := &Server{server: &http.Server{}, mux: http.NewServeMux()}
	s.server.Handler = http.HandlerFunc(s.serveHTTP)
	s.mux.HandleFunc("/hello", hello)
	return s
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

func hello(w http.ResponseWriter, r *http.Request) { w.Write([]byte("hi")) }

func main() {
	s := NewServer()
	ln, _ := net.Listen("tcp", ":8080")
	s.server.Serve(ln)
}
