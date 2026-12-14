package main

import (
	"github.com/ansrivas/fiberprometheus/v2"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/basicauth"
)

func main() {
	app := fiber.New()
	internal := app.Group("/internal")
	prometheus := fiberprometheus.New("my-service-name")
	prometheus.RegisterAt(internal, "/metrics", basicauth.New(basicauth.Config{Users: map[string]string{"ops": "secret"}}))
	app.Use(prometheus.Middleware)
	app.Get("/hello", func(c *fiber.Ctx) error { return c.SendString("hi") })
	app.Listen(":8080")
}
