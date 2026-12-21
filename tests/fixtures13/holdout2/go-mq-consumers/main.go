package main

import (
	"context"
	"log"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"
	amqp "github.com/rabbitmq/amqp091-go"
)

var pool *pgxpool.Pool

func register(ctx context.Context, body []byte) error {
	_, err := pool.Exec(ctx, "INSERT INTO users (email) VALUES ($1)", string(body))
	return err
}

func main() {
	ctx := context.Background()
	pool, _ = pgxpool.New(ctx, "postgres://localhost/app")

	conn, err := amqp.Dial("amqp://guest:guest@localhost:5672/")
	if err != nil {
		log.Fatal(err)
	}
	ch, _ := conn.Channel()
	_ = ch.ExchangeDeclare("rpc_server", "fanout", false, false, false, false, nil)
	q, _ := ch.QueueDeclare("", false, false, true, false, nil)
	_ = ch.QueueBind(q.Name, "", "rpc_server", false, nil)
	msgs, _ := ch.Consume(q.Name, "", false, false, false, false, nil)
	go func() {
		for d := range msgs {
			if d.Type == "v1.auth.register" {
				_ = register(ctx, d.Body)
			}
			d.Ack(false)
		}
	}()

	nc, _ := nats.Connect(nats.DefaultURL)
	_, _ = nc.Subscribe("rpc_server", func(m *nats.Msg) {
		if m.Header.Get("Handler") == "v1.auth.register" {
			_ = register(ctx, m.Data)
		}
	})
	select {}
}
