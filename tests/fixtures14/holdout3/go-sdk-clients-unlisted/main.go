package main

import (
	"net/http"

	"github.com/google/go-github/v32/github"
	"github.com/rollbar/rollbar-go"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/oauth2"
	oauthgithub "golang.org/x/oauth2/github"
)

var conf = &oauth2.Config{ClientID: "id", ClientSecret: "secret", Endpoint: oauthgithub.Endpoint}

func callback(w http.ResponseWriter, r *http.Request) {
	tok, err := conf.Exchange(r.Context(), r.FormValue("code"))
	if err != nil {
		rollbar.Error(err)
		http.Error(w, "oauth", 500)
		return
	}
	client := github.NewClient(oauth2.NewClient(r.Context(), oauth2.StaticTokenSource(tok)))
	u, _, err := client.Users.Get(r.Context(), "")
	if err != nil {
		rollbar.Error(err)
		return
	}
	w.Write([]byte(u.GetLogin()))
}

func main() {
	rollbar.SetToken("token")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /oauth/github/callback", callback)
	http.Serve(autocert.NewListener("example.org"), mux)
}
