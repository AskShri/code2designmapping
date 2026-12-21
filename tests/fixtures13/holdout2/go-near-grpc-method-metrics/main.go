package main

import (
	"database/sql"
	"net"

	"example.com/g1/interceptors"
	"example.com/g1/pb"
	"example.com/g1/svc"
	"github.com/grpc-ecosystem/go-grpc-middleware/v2/interceptors/logging"
	_ "github.com/lib/pq"
	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
)

func main() {
	db, _ := sql.Open("postgres", "")
	ai := interceptors.NewMetricsInterceptor(map[string][]string{"/techschool.pcbook.LaptopService/CreateLaptop": {"admin"}})
	s := grpc.NewServer(
		grpc.ChainUnaryInterceptor(logging.UnaryServerInterceptor(nil), ai.Unary()),
	)
	pb.RegisterLaptopServiceServer(s, svc.NewLaptopServer(db))
	pb.RegisterGreeterServer(s, &svc.GreeterServer{})
	reflection.Register(s)
	lis, _ := net.Listen("tcp", ":0")
	s.Serve(lis)
}
