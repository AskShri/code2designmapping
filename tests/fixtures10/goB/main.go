package main

import (
	"net/http"
	_ "net/http/pprof"
	_ "expvar"
)

func main() {
	srv := &http.Server{Addr: ":6060"}
	srv.ListenAndServe()
}
