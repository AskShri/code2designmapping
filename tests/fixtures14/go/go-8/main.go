package main

import (
	"database/sql"

	"example.com/app/app"
	"example.com/app/mq"
	_ "github.com/lib/pq"
	amqp "github.com/rabbitmq/amqp091-go"
)

func main() {
	db, _ := sql.Open("postgres", "postgres://localhost/app")
	conn, _ := amqp.Dial("amqp://localhost")
	ch, _ := conn.Channel()
	a := &app.App{Sub: &mq.Rabbit{Ch: ch, DB: db}}
	a.Run()
}
