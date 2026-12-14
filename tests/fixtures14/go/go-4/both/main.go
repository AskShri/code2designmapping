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

type taskServer struct{}

func AuthInterceptor(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok || len(md.Get("authorization")) == 0 {
		return nil, status.Error(codes.Unauthenticated, "missing token")
	}
	return handler(ctx, req)
}

func AuthStreamInterceptor(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	md, ok := metadata.FromIncomingContext(ss.Context())
	if !ok || len(md.Get("authorization")) == 0 {
		return status.Error(codes.Unauthenticated, "missing token")
	}
	return handler(srv, ss)
}

func main() {
	lis, _ := net.Listen("tcp", ":50051")
	s := grpc.NewServer(grpc.UnaryInterceptor(AuthInterceptor), grpc.StreamInterceptor(AuthStreamInterceptor))
	pb.RegisterTaskServiceServer(s, &taskServer{})
	s.Serve(lis)
}

func (taskServer) CreateTask(ctx context.Context, req *pb.CreateTaskRequest) (*pb.Task, error) {
	return &pb.Task{}, nil
}

func (taskServer) WatchTasks(req *pb.WatchRequest, stream grpc.ServerStreamingServer[pb.Task]) error {
	return stream.Send(&pb.Task{})
}
