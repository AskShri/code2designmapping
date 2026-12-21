package main

import (
	"example.com/app/mq"
	amqp "github.com/rabbitmq/amqp091-go"
)

func main() {
	conn, _ := amqp.Dial("amqp://localhost")
	ch, _ := conn.Channel()
	_ = mq.NewPublisher(ch)
	mq.NewConsumer(ch).Run()
}
