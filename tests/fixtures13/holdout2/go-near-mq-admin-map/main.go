package main

import (
	"os"

	"example.com/mq4/worker"
	amqp "github.com/rabbitmq/amqp091-go"
)

func main() {
	conn, _ := amqp.Dial("amqp://localhost")
	ch, _ := conn.Channel()
	w := worker.New(ch, os.Getenv("JOBS_QUEUE"), map[string]worker.AdminCmd{
		"reset": func(a []string) error { return nil },
		"drain": func(a []string) error { return nil },
	})
	go w.Run()
	_ = w.RunAdmin(os.Args[1], os.Args[2:])
}
