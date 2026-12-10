package main

import (
	"net"

	"github.com/ansrivas/fiberprometheus/v2"
	"github.com/gofiber/fiber/v2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
)

func main() {
	app := fiber.New()
	prometheus := fiberprometheus.New("my-service-name")
	prometheus.RegisterAt(app, "/metrics")
	app.Use(prometheus.Middleware)
	app.Get("/hello", func(c *fiber.Ctx) error { return c.SendString("hi") })
	go app.Listen(":8080")

	lis, _ := net.Listen("tcp", ":50051")
	s := grpc.NewServer()
	reflection.Register(s)
	s.Serve(lis)
}
