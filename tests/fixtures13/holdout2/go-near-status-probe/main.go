package main

import "github.com/gofiber/fiber/v2"

func main() {
	app := fiber.New()
	api := app.Group("/api")
	api.Get("/status", func(c *fiber.Ctx) error { return c.SendString("ok") })
	api.Get("/version", func(c *fiber.Ctx) error { return c.SendString("1") })
	app.Listen(":8080")
}
