package main

import (
	"database/sql"

	"example.com/app/app"
	"example.com/app/consumer"
	"example.com/app/pool"
	_ "github.com/lib/pq"
	amqp "github.com/rabbitmq/amqp091-go"
)

func main() {
	db, _ := sql.Open("postgres", "postgres://localhost/app")
	conn, _ := amqp.Dial("amqp://localhost")
	ch, _ := conn.Channel()
	p := pool.NewPool()
	p.Start("cpu")
	c := consumer.New(ch, db)
	c.Start("invoices")
	a := &app.App{Workers: pool.NewPool(), Bus: consumer.New(ch, db)}
	a.Run()
}
