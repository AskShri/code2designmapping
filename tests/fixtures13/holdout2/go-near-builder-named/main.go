package main

import (
	"database/sql"
	"net/http"
	"strings"

	sq "github.com/Masterminds/squirrel"
	"github.com/go-chi/chi/v5"
	"github.com/gorilla/sessions"
	_ "github.com/lib/pq"
)

var db *sql.DB
var store = sessions.NewCookieStore([]byte("k"))

func h(w http.ResponseWriter, r *http.Request) {
	var b strings.Builder
	b.WriteString("x")
	urlBuilder := NewURLBuilder()
	u := urlBuilder.From("https://example.com").Join("api").String()
	_ = u
	cache.Delete("session_key")
	_, _ = sq.Select("1").RunWith(db).Exec()
}

func main() {
	r := chi.NewRouter()
	r.Get("/x", h)
	http.ListenAndServe(":8080", r)
}
