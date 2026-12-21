package main

import (
	jwtware "github.com/gofiber/contrib/jwt"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/basicauth"
	"github.com/gofiber/fiber/v2/middleware/keyauth"
)

func fiberServer() {
	app := fiber.New()
	app.Get("/open", fh)
	adm := app.Group("/adm")
	adm.Use(basicauth.New(basicauth.Config{}))
	adm.Post("/reset", fh)
	app.Post("/key", keyauth.New(keyauth.Config{}), fh)
	ml := app.Group("/ml", jwtware.New(jwtware.Config{
		SigningKey: jwtware.SigningKey{Key: []byte("secret")},
	}))
	ml.Get("/b", fh)
	app.Listen(":3000")
}

func fh(c *fiber.Ctx) error { return c.SendString("x") }
