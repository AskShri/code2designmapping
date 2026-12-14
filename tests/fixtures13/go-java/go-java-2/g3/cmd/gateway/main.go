package main

import (
	"log"
	"net"
	"net/http"
	"os"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func serveMetrics(addr string) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	go http.ListenAndServe(addr, mux)
}

func dialInventory(addr string) *grpc.ClientConn {
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Fatalf("dial %s: %v", addr, err)
	}
	return conn
}

type config struct {
	InventoryAddr string
}

func main() {
	metricsAddr := os.Getenv("METRICS_ADDR")
	serveMetrics(metricsAddr)
	cfg := config{InventoryAddr: "inventory.internal:9090"}
	conn := dialInventory(cfg.InventoryAddr)
	defer conn.Close()
	lis, _ := net.Listen("tcp", ":9000")
	_ = lis
}
