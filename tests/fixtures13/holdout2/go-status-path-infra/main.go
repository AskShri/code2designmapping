package main

import "github.com/gofiber/fiber/v2"

func transition(c *fiber.Ctx) error { return c.SendStatus(204) }

func main() {
	app := fiber.New()
	app.Get("/healthz", func(c *fiber.Ctx) error { return c.SendStatus(200) })
	tasks := app.Group("/v1/tasks")
	tasks.Patch("/:id/status", transition)
	app.Listen(":8080")
}
