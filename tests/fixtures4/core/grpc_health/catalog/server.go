package main

import (
	"context"
	"net"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	pb "example.com/catalog/genproto"
)

type catalog struct {
	pool *pgxpool.Pool
}

func (c *catalog) ListProducts(ctx context.Context, req *pb.Empty) (*pb.ListProductsResponse, error) {
	rows, err := c.pool.Query(ctx, "SELECT id, name FROM products")
	_ = rows
	return &pb.ListProductsResponse{}, err
}

func main() {
	lis, _ := net.Listen("tcp", ":3550")
	srv := grpc.NewServer()
	svc := &catalog{}
	pb.RegisterCatalogServiceServer(srv, svc)
	healthpb.RegisterHealthServer(srv, health.NewServer())
	srv.Serve(lis)
}
