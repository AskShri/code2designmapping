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

func AuthInterceptor(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		md, ok := metadata.FromIncomingContext(ctx)
		if !ok || len(md.Get("authorization")) == 0 {
			return nil, status.Error(codes.Unauthenticated, "missing token")
		}
		return handler(ctx, req)
}

func main() {
	lis, _ := net.Listen("tcp", ":50051")
	opts := []grpc.ServerOption{
		// grpc.UnaryInterceptor(AuthInterceptor), // disabled until clients send tokens
	}
	s := grpc.NewServer(opts...)
	pb.RegisterAuthServiceServer(s, &authServer{})
	pb.RegisterTaskServiceServer(s, &taskServer{})
	s.Serve(lis)
}
