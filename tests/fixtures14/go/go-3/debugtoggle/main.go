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

func main() {
	lis, _ := net.Listen("tcp", ":50051")
	opts := []grpc.ServerOption{grpc.ChainUnaryInterceptor(AuthInterceptor)}
	if os.Getenv("DEBUG") != "" {
		opts = append(opts, grpc.MaxRecvMsgSize(1<<20))
	}
	s := grpc.NewServer(opts...)
	pb.RegisterAuthServiceServer(s, &authServer{})
	pb.RegisterTaskServiceServer(s, &taskServer{})
	s.Serve(lis)
	_ = log.Printf; _ = strings.ToLower
}
