package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func dialPayments(addr string) *grpc.ClientConn {
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Fatalf("dial payments: %v", err)
	}
	return conn
}

func main() {
	paymentsAddr := flag.String("payments", "payments.prod.svc:9000", "payments service address")
	flag.Parse()
	ctx := context.Background()
	collectorAddr := os.Getenv("OTEL_COLLECTOR_ADDR")
	tp, err := initTracer(ctx, collectorAddr)
	if err != nil {
		log.Fatal(err)
	}
	defer tp.Shutdown(ctx)
	conn := dialPayments(*paymentsAddr)
	defer conn.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	log.Fatal(http.ListenAndServe(":8080", mux))
}
