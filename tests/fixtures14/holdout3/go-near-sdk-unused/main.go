package main

import (
	"net/http"

	"github.com/rollbar/rollbar-go"
	"golang.org/x/oauth2"
)

// a self-hosted authorization server: no provider endpoint package
var conf = &oauth2.Config{ClientID: "id", Endpoint: oauth2.Endpoint{AuthURL: "https://sso.internal.example/auth", TokenURL: "https://sso.internal.example/token"}}

func callback(w http.ResponseWriter, r *http.Request) {
	conf.Exchange(r.Context(), r.FormValue("code"))
	w.Write([]byte("ok"))
}

func hello(w http.ResponseWriter, r *http.Request) { w.Write([]byte("hi")) }

func main() {
	rollbar.SetToken("token")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /callback", callback)
	mux.HandleFunc("GET /hello", hello)
	http.ListenAndServe(":8080", mux)
}
