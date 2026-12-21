package main

import (
	"net/http"
	_ "net/http/pprof"
)

func api(w http.ResponseWriter, r *http.Request) {}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/api", api)
	srv := &http.Server{Addr: ":8080"}
	srv.Handler = mux
	srv.ListenAndServe()
}
