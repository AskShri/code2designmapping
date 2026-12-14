package consumer

import (
	"database/sql"

	amqp "github.com/rabbitmq/amqp091-go"
)

type Consumer struct {
	ch *amqp.Channel
	db *sql.DB
}

func New(ch *amqp.Channel, db *sql.DB) *Consumer { return &Consumer{ch: ch, db: db} }

func (c *Consumer) Start(queue string) error {
	msgs, err := c.ch.Consume(queue, "", true, false, false, false, nil)
	if err != nil {
		return err
	}
	for d := range msgs {
		c.db.Exec("INSERT INTO orders (payload) VALUES ($1)", d.Body)
	}
	return nil
}
