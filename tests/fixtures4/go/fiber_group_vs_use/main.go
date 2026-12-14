package main

import (
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/basicauth"
)

func items(c *fiber.Ctx) error  { return c.JSON(nil) }
func things(c *fiber.Ctx) error { return c.JSON(nil) }

func main() {
	app := fiber.New()
	a := app.Group("/a", basicauth.New(basicauth.Config{Users: map[string]string{"john": "doe"}}))
	a.Get("/items", items)
	b := app.Group("/b")
	b.Use(basicauth.New(basicauth.Config{Users: map[string]string{"john": "doe"}}))
	b.Get("/things", things)
	app.Listen(":3000")
}
