package worker

import (
	"log"

	amqp "github.com/rabbitmq/amqp091-go"
)

// AdminCmd is an operator command typed on the admin console.
type AdminCmd func(args []string) error

type Worker struct {
	ch    *amqp.Channel
	queue string
	admin map[string]AdminCmd
}

func New(ch *amqp.Channel, queue string, admin map[string]AdminCmd) *Worker {
	return &Worker{ch: ch, queue: queue, admin: admin}
}

func (w *Worker) RunAdmin(name string, args []string) error {
	return w.admin[name](args)
}

func (w *Worker) Run() {
	msgs, _ := w.ch.Consume(w.queue, "", true, false, false, false, nil)
	for d := range msgs {
		log.Printf("%s", d.Body)
	}
}
