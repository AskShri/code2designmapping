package main

import (
	"database/sql"
	"net/http"
)

type Small struct{ n int }

type Handler struct {
	users *UserStore
}

type UserStore struct{ db *sql.DB }

func (s *UserStore) Get() { s.db.QueryRow("SELECT id FROM users") }

func (h *Handler) me(w http.ResponseWriter, r *http.Request) { h.users.Get() }

func main() {
	h := &Handler{}
	http.HandleFunc("GET /me", h.me)
	http.ListenAndServe(":8080", nil)
}
