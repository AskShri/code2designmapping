package main

import (
	"context"

	"github.com/redis/go-redis/v9"
	amqp "github.com/rabbitmq/amqp091-go"
)

// listen is never started: the queue it would consume has no caller that names it.
func listen(ch *amqp.Channel, queue string) {
	msgs, _ := ch.Consume(queue, "", true, false, false, false, nil)
	for range msgs {
	}
}

func main() {
	ctx := context.Background()
	rdb := redis.NewClient(&redis.Options{Addr: "localhost:6379"})
	sub := rdb.Subscribe(ctx, "events")
	for range sub.Channel() {
	}
}
