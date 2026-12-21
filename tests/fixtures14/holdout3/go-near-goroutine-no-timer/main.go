package main

import (
	"database/sql"
	"net/http"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

var db *sql.DB

// worker drains a channel: it runs per message, not on a schedule.
func worker(jobs <-chan int) {
	for id := range jobs {
		db.Exec("DELETE FROM jobs WHERE id = ?", id)
	}
}

// cleanup loops on a ticker but nothing starts it.
func cleanup() {
	for range time.Tick(time.Minute) {
		db.Exec("DELETE FROM sessions WHERE expired = 1")
	}
}

func main() {
	db, _ = sql.Open("sqlite3", "app.db")
	jobs := make(chan int)
	go worker(jobs)
	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("hi")) })
	http.ListenAndServe(":8080", mux)
}
