package main

import (
	"context"

	"github.com/IBM/sarama"
	"github.com/asaskevich/EventBus"
	"github.com/nats-io/nats.go"
	amqp "github.com/rabbitmq/amqp091-go"
	"github.com/redis/go-redis/v9"
)

type h struct{}

// The broker clients only publish here; every Subscribe/Consume below is on another library's value.
func main() {
	ctx := context.Background()
	nc, _ := nats.Connect(nats.DefaultURL)
	nc.Publish("only.publish", []byte("x"))
	conn, _ := amqp.Dial("amqp://localhost")
	ch, _ := conn.Channel()
	ch.Publish("ex", "key", false, false, amqp.Publishing{})
	bus := EventBus.New()
	bus.Subscribe("main:calculator", func(a, b int) {})
	client := redis.NewClient(&redis.Options{})
	ps := client.Subscribe(ctx, "mychannel")
	_ = ps
	group, _ := sarama.NewConsumerGroup([]string{"k:9092"}, "grp", nil)
	for {
		group.Consume(ctx, []string{"orders"}, h{})
	}
}
