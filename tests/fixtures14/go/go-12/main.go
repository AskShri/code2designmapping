package main

import (
	"context"
	"net"
	"net/http"

	pb "example.com/gk/proto"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
)

type taskServer struct{}

func main() {
	lis, _ := net.Listen("tcp", ":50051")
	s := grpc.NewServer()
	pb.RegisterTaskServiceServer(s, &taskServer{})
	// reflection.Register(s)
	_ = reflection.Register
	mux := runtime.NewServeMux()
	pb.RegisterTaskServiceHandlerServer(context.Background(), mux, &taskServer{})
	go http.ListenAndServe(":8080", mux)
	s.Serve(lis)
}
