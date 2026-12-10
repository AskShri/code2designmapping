package main

import (
	"context"
	"database/sql"
	"net"

	pb "example.com/g2/proto"
	_ "github.com/lib/pq"
	"google.golang.org/grpc"
)

var db *sql.DB

type authServer struct{}

func (a *authServer) Login(ctx context.Context, email string) error {
	_, err := db.ExecContext(ctx, "UPDATE users SET last_login = now() WHERE email = $1", email)
	return err
}

type taskServer struct{}

func (t *taskServer) CreateTask(ctx context.Context, title string) error {
	_, err := db.ExecContext(ctx, "INSERT INTO tasks (title) VALUES ($1)", title)
	return err
}

func main() {
	db, _ = sql.Open("postgres", "postgres://localhost/app")
	lis, _ := net.Listen("tcp", ":50051")
	s := grpc.NewServer()
	pb.RegisterAuthServiceServer(s, &authServer{})
	ts := &taskServer{}
	pb.RegisterTaskServiceServer(s, ts)
	s.Serve(lis)
}
