package main

import (
	"context"
	"database/sql"

	_ "github.com/lib/pq"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	amqp "github.com/rabbitmq/amqp091-go"
)

func main() {
	ctx := context.Background()
	db, _ := sql.Open("postgres", "postgres://localhost/app")
	nc, _ := nats.Connect(nats.DefaultURL)
	js, _ := jetstream.New(nc)
	cons, _ := js.CreateOrUpdateConsumer(ctx, "ORDERS", jetstream.ConsumerConfig{Durable: "worker", FilterSubject: "ORDERS.created"})
	cons.Consume(func(msg jetstream.Msg) {
		db.Exec("INSERT INTO orders (payload) VALUES ($1)", msg.Data())
		msg.Ack()
	})

	conn, _ := amqp.Dial("amqp://localhost")
	ch, _ := conn.Channel()
	msgs, _ := ch.ConsumeWithContext(ctx, "invoices", "", true, false, false, false, nil)
	for d := range msgs {
		db.Exec("INSERT INTO invoices (payload) VALUES ($1)", d.Body)
	}
}
