package main

import (
	"net/http"
	_ "net/http/pprof"
)

type Server struct {
	server *http.Server
}

func main() {
	http.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("hi")) })
	s := &Server{server: &http.Server{Addr: ":8080"}}
	s.server.Handler = nil
	s.server.ListenAndServe()
}
