package main

import "net/http"

func api(w http.ResponseWriter, r *http.Request) {}

func main() {
	startDebug()
	mux := http.NewServeMux()
	mux.HandleFunc("/api", api)
	srv := &http.Server{Addr: ":8080"}
	srv.Handler = mux
	srv.ListenAndServe()
}
