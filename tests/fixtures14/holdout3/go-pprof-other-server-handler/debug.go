package main

import (
	"net/http"
	_ "net/http/pprof"
)

func startDebug() {
	srv := &http.Server{Addr: ":6060"}
	go srv.ListenAndServe()
}
