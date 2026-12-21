package main

import (
	"github.com/ansrivas/fiberprometheus/v2"
	"github.com/gofiber/fiber/v2"
	"google.golang.org/grpc"

	"example.com/nl/reflection"
)

func main() {
	app := fiber.New()
	prometheus := fiberprometheus.New("svc")
	app.Use(prometheus.Middleware)
	app.Get("/hello", func(c *fiber.Ctx) error { return c.SendString("hi") })
	go app.Listen(":8080")

	s := grpc.NewServer()
	reflection.Register(s)
}
