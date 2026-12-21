package mq

import (
	"log"

	amqp "github.com/rabbitmq/amqp091-go"
)

type Consumer struct {
	ch    *amqp.Channel
	queue string
}

func NewConsumer(ch *amqp.Channel) *Consumer {
	return &Consumer{ch: ch, queue: "orders.in"}
}

func (c *Consumer) Run() error {
	msgs, err := c.ch.Consume(c.queue, "", true, false, false, false, nil)
	if err != nil {
		return err
	}
	for d := range msgs {
		log.Println(string(d.Body))
	}
	return nil
}
