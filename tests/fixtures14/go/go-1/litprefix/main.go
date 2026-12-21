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

const publicPrefix = "/api.v1.TaskService/"

func AuthInterceptor(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	if info.FullMethod == "/api.v1.AuthService/Login" || strings.HasPrefix(info.FullMethod, publicPrefix) {
		return handler(ctx, req)
	}
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok || len(md.Get("authorization")) == 0 {
		return nil, status.Error(codes.Unauthenticated, "missing token")
	}
	return handler(ctx, req)
}

func main() {
	lis, _ := net.Listen("tcp", ":50051")
	s := grpc.NewServer(grpc.UnaryInterceptor(AuthInterceptor))
	pb.RegisterAuthServiceServer(s, &authServer{})
	pb.RegisterTaskServiceServer(s, &taskServer{})
	s.Serve(lis)
}

