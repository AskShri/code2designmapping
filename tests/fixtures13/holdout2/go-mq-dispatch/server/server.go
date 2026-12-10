package server

import (
	"context"

	amqp "github.com/rabbitmq/amqp091-go"
)

// Handler serves one message type.
type Handler func(ctx context.Context, d *amqp.Delivery) (any, error)

type Server struct {
	exchange string
	routes   map[string]Handler
	ch       *amqp.Channel
}

func New(url, exchange string, routes map[string]Handler) (*Server, error) {
	conn, err := amqp.Dial(url)
	if err != nil {
		return nil, err
	}
	ch, _ := conn.Channel()
	return &Server{exchange: exchange, routes: routes, ch: ch}, nil
}

func (s *Server) Run(ctx context.Context) error {
	q, err := s.ch.QueueDeclare("", false, true, true, false, nil)
	if err != nil {
		return err
	}
	if err := s.ch.QueueBind(q.Name, "", s.exchange, false, nil); err != nil {
		return err
	}
	msgs, err := s.ch.Consume(q.Name, "", false, false, false, false, nil)
	if err != nil {
		return err
	}
	for d := range msgs {
		h, ok := s.routes[d.Type]
		if ok {
			_, _ = h(ctx, &d)
		}
		d.Ack(false)
	}
	return nil
}
