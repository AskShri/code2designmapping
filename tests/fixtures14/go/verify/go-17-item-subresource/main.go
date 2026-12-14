package main

import (
	"database/sql"
	"net/http"

	"github.com/go-chi/chi/v5"
	_ "github.com/lib/pq"
)

var db, _ = sql.Open("postgres", "postgres://localhost/app")

func campaignMetrics(w http.ResponseWriter, r *http.Request) {
	db.Query("SELECT clicks, revenue FROM campaign_stats WHERE campaign_id = $1", chi.URLParam(r, "id"))
}

func deviceHealth(w http.ResponseWriter, r *http.Request) {
	db.Query("SELECT battery, last_seen FROM devices WHERE id = $1", chi.URLParam(r, "id"))
}

func main() {
	r := chi.NewRouter()
	r.Get("/campaigns/{id}/metrics", campaignMetrics)
	r.Get("/devices/{id}/health", deviceHealth)
	r.Get("/{tenant}/healthz", func(w http.ResponseWriter, r *http.Request) {})
	http.ListenAndServe(":8080", r)
}
