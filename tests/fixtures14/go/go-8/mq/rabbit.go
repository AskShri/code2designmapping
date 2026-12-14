package mq

import (
	"database/sql"

	amqp "github.com/rabbitmq/amqp091-go"
)

type Rabbit struct {
	Ch *amqp.Channel
	DB *sql.DB
}

func (r *Rabbit) Listen(queue string) error {
	msgs, err := r.Ch.Consume(queue, "", true, false, false, false, nil)
	if err != nil {
		return err
	}
	for d := range msgs {
		r.DB.Exec("INSERT INTO orders (payload) VALUES ($1)", d.Body)
	}
	return nil
}
