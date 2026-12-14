package main

import "net/http"

func proxy(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	resp, err := http.Get("https://" + host)
	if err == nil {
		resp.Body.Close()
	}
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/proxy", proxy)
	http.ListenAndServe(":8080", mux)
}
