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

func main() {
	lis, _ := net.Listen("tcp", ":50051")
	// only the unary interceptor is installed: the server-streaming WatchTasks RPC is not authenticated
	s := grpc.NewServer(grpc.UnaryInterceptor(AuthInterceptor))
	pb.RegisterTaskServiceServer(s, &taskServer{})
	s.Serve(lis)
}

func (taskServer) CreateTask(ctx context.Context, req *pb.CreateTaskRequest) (*pb.Task, error) {
	return &pb.Task{}, nil
}

func (taskServer) WatchTasks(req *pb.WatchRequest, stream grpc.ServerStreamingServer[pb.Task]) error {
	return stream.Send(&pb.Task{})
}
