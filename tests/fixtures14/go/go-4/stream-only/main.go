package main

import (
	"context"
	"net"

	pb "example.com/gk/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type authServer struct{}
type taskServer struct{}

func AuthStreamInterceptor(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	md, ok := metadata.FromIncomingContext(ss.Context())
	if !ok || len(md.Get("authorization")) == 0 {
		return status.Error(codes.Unauthenticated, "missing token")
	}
	return handler(srv, ss)
}

func main() {
	lis, _ := net.Listen("tcp", ":50051")
	s := grpc.NewServer(grpc.StreamInterceptor(AuthStreamInterceptor))
	pb.RegisterAuthServiceServer(s, &authServer{})
	pb.RegisterTaskServiceServer(s, &taskServer{})
	s.Serve(lis)
}

// Unary RPCs: a stream interceptor never runs for them.
func (taskServer) CreateTask(ctx context.Context, req *pb.CreateTaskRequest) (*pb.Task, error) { return &pb.Task{}, nil }
func (authServer) Login(ctx context.Context, req *pb.LoginRequest) (*pb.Token, error)        { return &pb.Token{}, nil }
