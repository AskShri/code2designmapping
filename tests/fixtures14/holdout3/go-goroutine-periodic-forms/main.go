package main

import (
	"context"
	"database/sql"
	"net/http"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

var db *sql.DB

// refresh waits on the ticker in a select and works after it.
func refresh(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			_ = now
		}
		db.ExecContext(ctx, "DELETE FROM sessions WHERE expired = 1")
	}
}

// sweep sleeps between iterations.
func sweep() {
	for {
		db.Exec("DELETE FROM tokens WHERE used = 1")
		time.Sleep(time.Hour)
	}
}

func main() {
	db, _ = sql.Open("sqlite3", "app.db")
	go refresh(context.Background())
	go sweep()
	http.ListenAndServe(":8080", nil)
}
