package store

import (
	"context"
	"database/sql"

	_ "github.com/mattn/go-sqlite3"
)

type ItemService struct {
	db *sql.DB
}

func NewItemService(db *sql.DB) *ItemService { return &ItemService{db: db} }

func (s *ItemService) FindItems(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT name FROM items ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return nil, nil
}
