package main

import (
	"context"
	"database/sql"

	"example.com/app/server"
	_ "github.com/mattn/go-sqlite3"
)

type sqlStore struct{ db *sql.DB }

func (s *sqlStore) Items(ctx context.Context) ([]string, error) {
	s.db.QueryContext(ctx, "SELECT name FROM items")
	return nil, nil
}

func main() {
	db, _ := sql.Open("sqlite3", "x.db")
	srv := server.New(nil)
	srv.Store = &sqlStore{db: db}
	srv.Run()
}
