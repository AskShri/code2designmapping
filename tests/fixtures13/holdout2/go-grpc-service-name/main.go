package main

import (
	"net"

	pb "example.com/gs/proto"
	"google.golang.org/grpc"
)

type server struct{}

func main() {
	lis, _ := net.Listen("tcp", ":50051")
	s := grpc.NewServer()
	pb.RegisterTranslationServer(s, &server{})
	s.Serve(lis)
}
