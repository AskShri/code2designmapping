package main

import (
	"net"

	"example.com/g2/pb"
	grpc_ctxtags "github.com/grpc-ecosystem/go-grpc-middleware/tags"
	grpc_middleware "github.com/grpc-ecosystem/go-grpc-middleware"
	grpc_recovery "github.com/grpc-ecosystem/go-grpc-middleware/recovery"
	"google.golang.org/grpc"
)

type laptop struct{}
type greeter struct{}

func main() {
	s := grpc.NewServer(
		grpc.StreamInterceptor(grpc_middleware.ChainStreamServer(grpc_recovery.StreamServerInterceptor())),
		grpc.UnaryInterceptor(grpc_middleware.ChainUnaryServer(
			grpc_recovery.UnaryServerInterceptor(),
			grpc_ctxtags.UnaryServerInterceptor(),
		)),
	)
	pb.RegisterLaptopServiceServer(s, &laptop{})
	pb.RegisterGreeterServer(s, &greeter{})
	lis, _ := net.Listen("tcp", ":0")
	s.Serve(lis)
}
