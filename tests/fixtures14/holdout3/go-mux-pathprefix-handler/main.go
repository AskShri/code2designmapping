package main

import (
	"net/http"

	"github.com/gorilla/mux"
)

func main() {
	r := mux.NewRouter()
	r.PathPrefix("/assets/").
		Handler(http.StripPrefix("/assets/", http.FileServer(http.Dir("assets"))))
	r.PathPrefix("/static/").Handler(http.StripPrefix("/static/", http.FileServer(http.Dir("static"))))
	r.HandleFunc("/hello", hello).Methods("GET")
	http.ListenAndServe(":8080", r)
}

func hello(w http.ResponseWriter, r *http.Request) { w.Write([]byte("hi")) }
