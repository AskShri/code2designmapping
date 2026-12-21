package main

import (
	"database/sql"
	"log"

	_ "github.com/lib/pq"

	amqp "github.com/rabbitmq/amqp091-go"
	"github.com/nats-io/nats.go"
)

func main() {
	conn, _ := amqp.Dial("amqp://guest:guest@localhost:5672/")
	ch, _ := conn.Channel()
	go receiveHello(ch)
	go receiveLogs(ch)

	nc, _ := nats.Connect(nats.DefaultURL)
	nc.QueueSubscribe("orders.created", "workers", func(m *nats.Msg) {
		log.Println(string(m.Data))
	})
	db, _ := sql.Open("postgres", "")
	c := make(chan *nats.Msg, 64)
	nc.ChanSubscribe("events.audit", c)
	go func() {
		for m := range c {
			db.Exec("INSERT INTO audit_events (body) VALUES ($1)", m.Data)
		}
	}()
	sub, _ := nc.SubscribeSync("updates")
	_ = sub
	js, _ := nc.JetStream()
	js.Subscribe("ORDERS.*", func(m *nats.Msg) { m.Ack() })
	nc.Publish("outgoing.only", []byte("x"))
	select {}
}
