package svc

import (
	"context"
	"database/sql"
)

type LaptopServer struct{ db *sql.DB }
type GreeterServer struct{ db *sql.DB }

func NewLaptopServer(db *sql.DB) *LaptopServer { return &LaptopServer{db: db} }

func (s *LaptopServer) Create(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO laptops (id) VALUES (1)")
	return err
}

func (s *GreeterServer) Hello(ctx context.Context) error {
	_, err := s.db.QueryContext(ctx, "SELECT * FROM greetings")
	return err
}
