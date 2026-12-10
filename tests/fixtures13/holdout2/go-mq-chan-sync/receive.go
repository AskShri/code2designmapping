package main

import (
	"log"

	amqp "github.com/rabbitmq/amqp091-go"
)

func receiveHello(ch *amqp.Channel) {
	q, err := ch.QueueDeclare(
		"hello", // name
		false, false, false, false, nil,
	)
	if err != nil {
		log.Fatal(err)
	}
	msgs, err := ch.Consume(
		q.Name, // queue
		"",     // consumer
		true, false, false, false, nil,
	)
	if err != nil {
		log.Fatal(err)
	}
	for d := range msgs {
		log.Printf("Received a message: %s", d.Body)
	}
}

func receiveLogs(ch *amqp.Channel) {
	err := ch.ExchangeDeclare("logs", "fanout", true, false, false, false, nil)
	q, err := ch.QueueDeclare("", false, false, true, false, nil)
	err = ch.QueueBind(q.Name, "", "logs", false, nil)
	_ = err
	msgs, _ := ch.Consume(q.Name, "", true, false, false, false, nil)
	for d := range msgs {
		log.Printf(" [x] %s", d.Body)
	}
}
