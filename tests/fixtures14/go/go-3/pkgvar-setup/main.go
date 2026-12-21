package main

import (
	"context"
	"log"
	"net"
	"os"
	"strings"

	pb "example.com/gk/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type authServer struct{}
type taskServer struct{}

func AuthInterceptor(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok || len(md.Get("authorization")) == 0 {
		return nil, status.Error(codes.Unauthenticated, "missing token")
	}
	return handler(ctx, req)
}
func LogInterceptor(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	return handler(ctx, req)
}

var serverOpts = []grpc.ServerOption{grpc.UnaryInterceptor(LogInterceptor)}

func enableAuth() {
	serverOpts = append(serverOpts, grpc.ChainUnaryInterceptor(AuthInterceptor))
}

func main() {
	lis, _ := net.Listen("tcp", ":50051")
	if os.Getenv("AUTH") != "" {
		enableAuth()
	}
	s := grpc.NewServer(serverOpts...)
	pb.RegisterAuthServiceServer(s, &authServer{})
	pb.RegisterTaskServiceServer(s, &taskServer{})
	s.Serve(lis)
	_ = os.Args; _ = log.Printf; _ = strings.ToLower
}
