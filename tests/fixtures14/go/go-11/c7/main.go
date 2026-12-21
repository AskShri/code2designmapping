package main

import (
	"context"
	"database/sql"

	"example.com/md/config"
	"example.com/md/handlers"
	"example.com/md/server"
	_ "github.com/lib/pq"
)

func main() {
	var cfg config.Config
	db, _ := sql.Open("postgres", "postgres://localhost/app")
	srv, err := server.New(cfg.AMQP.URL, cfg.AMQP.Exchange, handlers.Routes(db, []byte("k")))
	if err != nil {
		panic(err)
	}
	billing, _ := server.New(cfg.AMQP.URL, "billing_rpc", handlers.BillingRoutes(db))
	go billing.Run(context.Background())
	_ = srv.Run(context.Background())
}
