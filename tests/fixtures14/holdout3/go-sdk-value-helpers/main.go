package main

import (
	"database/sql"
	"encoding/json"
	"net/http"

	"github.com/google/go-github/v50/github"
	"github.com/slack-go/slack"
	_ "github.com/mattn/go-sqlite3"
)

var db *sql.DB

// render builds a GitHub-shaped payload locally; no API call is made.
func render(w http.ResponseWriter, r *http.Request) {
	repo := &github.Repository{Name: github.String("x"), Private: github.Bool(false)}
	opt := slack.MsgOptionText("hello", false)
	_ = opt
	db.QueryContext(r.Context(), "SELECT id FROM repos")
	json.NewEncoder(w).Encode(repo)
}

func main() {
	db, _ = sql.Open("sqlite3", "app.db")
	http.HandleFunc("/render", render)
	http.ListenAndServe(":8080", nil)
}
