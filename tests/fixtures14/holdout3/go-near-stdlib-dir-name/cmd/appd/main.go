package main

import (
	"net/http"
)

func fail(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "boom", 500)
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/fail", fail)
	http.ListenAndServe(":8080", mux)
}
