package main

import (
	"log"
	"os"

	"github.com/nats-io/nats.go"
	amqp "github.com/rabbitmq/amqp091-go"
)

func getEnv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	queue := os.Getenv("ORDERS_QUEUE")
	if queue == "" {
		log.Fatal("ORDERS_QUEUE is required")
	}
	conn, _ := amqp.Dial("amqp://localhost")
	ch, _ := conn.Channel()
	msgs, _ := ch.Consume(queue, "", true, false, false, false, nil)
	for d := range msgs {
		log.Println(string(d.Body))
	}
	subject := getEnv("EVENTS_SUBJECT", "events.all")
	nc, _ := nats.Connect(nats.DefaultURL)
	nc.Subscribe(subject, func(m *nats.Msg) { log.Println(string(m.Data)) })
}
