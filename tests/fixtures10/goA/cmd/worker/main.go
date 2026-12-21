package main

import "net/http"

func main() {
	http.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {})
	http.ListenAndServe(":9090", nil)
}
