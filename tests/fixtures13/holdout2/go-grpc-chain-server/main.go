package main

import (
	"context"
	"net"

	"example.com/g2/pb"
	grpc_auth "github.com/grpc-ecosystem/go-grpc-middleware/auth"
	grpc_middleware "github.com/grpc-ecosystem/go-grpc-middleware"
	grpc_recovery "github.com/grpc-ecosystem/go-grpc-middleware/recovery"
	"google.golang.org/grpc"
)

type laptop struct{}
type greeter struct{}

func authFunc(ctx context.Context) (context.Context, error) {
	token, err := grpc_auth.AuthFromMD(ctx, "bearer")
	if err != nil {
		return nil, err
	}
	_ = token
	return ctx, nil
}

func main() {
	s := grpc.NewServer(
		grpc.StreamInterceptor(grpc_middleware.ChainStreamServer(grpc_recovery.StreamServerInterceptor())),
		grpc.UnaryInterceptor(grpc_middleware.ChainUnaryServer(
			grpc_recovery.UnaryServerInterceptor(),
			grpc_auth.UnaryServerInterceptor(authFunc),
		)),
	)
	pb.RegisterLaptopServiceServer(s, &laptop{})
	pb.RegisterGreeterServer(s, &greeter{})
	lis, _ := net.Listen("tcp", ":0")
	s.Serve(lis)
}
