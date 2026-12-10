package main

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func listTags(w http.ResponseWriter, r *http.Request) {
	t := Tags{db}
	t.Load()
}

func listTagsVar(w http.ResponseWriter, r *http.Request) {
	var t Tags
	t.Load()
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /tags", listTags)
	mux.HandleFunc("GET /tags2", listTagsVar)
	http.ListenAndServe(":8080", mux)
}
