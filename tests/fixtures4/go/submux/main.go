package main

import "net/http"

func requireAuth(next http.Handler) http.Handler { return next }

func items(w http.ResponseWriter, r *http.Request)  {}
func orders(w http.ResponseWriter, r *http.Request) {}

func main() {
	mux := http.NewServeMux()
	api := http.NewServeMux()
	api.HandleFunc("GET /items", items)
	mux.Handle("/api/", http.StripPrefix("/api", requireAuth(api)))
	v2 := http.NewServeMux()
	v2.HandleFunc("GET /v2/orders", orders)
	mux.Handle("/v2/", requireAuth(v2))
	mux.Handle("/admin/", http.StripPrefix("/admin", requireAuth(adminMux())))
	http.ListenAndServe(":8080", mux)
}

func adminMux() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /stats", stats)
	return m
}

func stats(w http.ResponseWriter, r *http.Request) {}
