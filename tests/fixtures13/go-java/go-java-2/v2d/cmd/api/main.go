package main

import (
	"flag"
	"net/http"
	"os"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func health() {
	addr := os.Getenv("HEALTH_ADDR")
	http.ListenAndServe(addr, nil)
}

func serve(target string) {
	http.ListenAndServe(target, nil)
}

func connect(addr string) *grpc.ClientConn {
	c, _ := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	return c
}

func main() {
	shipping := flag.String("shipping", "shipping:9000", "")
	flag.Parse()
	go serve(os.Getenv("PUBLIC_ADDR"))
	go health()
	connect(*shipping)
}
