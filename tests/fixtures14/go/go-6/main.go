package main

import (
	"database/sql"

	"example.com/app/consumer"
	"example.com/app/httpserver"
	_ "github.com/lib/pq"
	amqp "github.com/rabbitmq/amqp091-go"
)

func main() {
	db, _ := sql.Open("postgres", "postgres://localhost/app")
	conn, _ := amqp.Dial("amqp://localhost")
	ch, _ := conn.Channel()
	srv := httpserver.New()
	go srv.Start(":8080")
	c := consumer.New(ch, db)
	c.Start("orders.created")
}
