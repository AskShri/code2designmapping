package main

import (
	"net/http"

	"github.com/gorilla/mux"
)

func requireAuth(next http.Handler) http.Handler { return next }

func items(w http.ResponseWriter, r *http.Request)  {}
func health(w http.ResponseWriter, r *http.Request) {}

func main() {
	r := mux.NewRouter()
	r.HandleFunc("/health", health).Methods("GET")
	sub := mux.NewRouter()
	sub.HandleFunc("/items", items).Methods("GET")
	r.PathPrefix("/api").Handler(http.StripPrefix("/api", requireAuth(sub)))
	http.ListenAndServe(":8080", r)
}
