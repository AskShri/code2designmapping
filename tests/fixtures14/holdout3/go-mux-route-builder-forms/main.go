package main

import (
	"net/http"

	"github.com/gorilla/mux"
)

func a(w http.ResponseWriter, r *http.Request) {}
func b(w http.ResponseWriter, r *http.Request) {}
func c(w http.ResponseWriter, r *http.Request) {}

func main() {
	rt := mux.NewRouter()
	rt.Path("/a").HandlerFunc(a).Methods("POST")
	rt.Methods(http.MethodPut).
		Path("/b").
		Queries("x", "{x}").
		HandlerFunc(b)
	rt.Host("api.example.com").Path("/c").HandlerFunc(c)
	rt.HandleFunc("/d", c).Methods("DELETE")
	rt.PathPrefix("/static/").Handler(http.StripPrefix("/static/", http.FileServer(http.Dir("./s"))))
	http.ListenAndServe(":8080", rt)
}

func init() {
	rt := mux.NewRouter()
	sub := rt.Host("admin.example.com").Subrouter()
	_ = sub
}
