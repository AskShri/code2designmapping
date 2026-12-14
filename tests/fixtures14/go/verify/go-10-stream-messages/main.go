package main

import (
	"context"
	"database/sql"

	_ "github.com/lib/pq"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

func main() {
	ctx := context.Background()
	db, _ := sql.Open("postgres", "postgres://localhost/app")
	nc, _ := nats.Connect(nats.DefaultURL)
	js, _ := jetstream.New(nc)
	stream, _ := js.CreateStream(ctx, jetstream.StreamConfig{Name: "ORDERS", Subjects: []string{"ORDERS.*"}})
	cons, _ := stream.CreateOrUpdateConsumer(ctx, jetstream.ConsumerConfig{Durable: "worker", FilterSubject: "ORDERS.paid"})
	it, _ := cons.Messages()
	for {
		msg, err := it.Next()
		if err != nil {
			return
		}
		db.Exec("INSERT INTO payments (payload) VALUES ($1)", msg.Data())
		msg.Ack()
	}
}
