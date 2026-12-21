package main

import (
	"database/sql"

	_ "github.com/lib/pq"
	"github.com/nats-io/nats.go"
)

var db *sql.DB

func handleOrder(m *nats.Msg) {
	db.Exec("INSERT INTO orders (payload) VALUES ($1)", m.Data)
	m.Ack()
}

func main() {
	db, _ = sql.Open("postgres", "postgres://localhost/app")
	nc, _ := nats.Connect(nats.DefaultURL)
	js, _ := nc.JetStream()
	js.Subscribe("ORDERS.created", handleOrder, nats.Durable("orders-worker"), nats.ManualAck())
	js.QueueSubscribe("ORDERS.paid", "workers", func(m *nats.Msg) {
		db.Exec("UPDATE invoices SET paid = true WHERE id = $1", m.Data)
	}, nats.Durable("paid-worker"))
	nc.Subscribe("plain.subject", handleOrder)
	select {}
}
