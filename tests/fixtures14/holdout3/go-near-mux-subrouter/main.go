package main

import (
	"net/http"

	"github.com/gorilla/mux"
)

func main() {
	r := mux.NewRouter()
	api := r.PathPrefix("/api").Subrouter()
	api.HandleFunc("/items", items).Methods("GET")
	v2 := mux.NewRouter()
	v2.HandleFunc("/things", items).Methods("POST")
	r.PathPrefix("/v2").Handler(v2)
	r.Path("/ping").Methods("GET").HandlerFunc(items)
	http.ListenAndServe(":8080", r)
}

func items(w http.ResponseWriter, r *http.Request) { w.Write([]byte("[]")) }
