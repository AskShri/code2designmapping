package main

import (
	"sync"

	"github.com/gofiber/fiber/v2"
	"github.com/jackc/pgx/v5/pgxpool"
)

var pool *pgxpool.Pool

type store struct{ m sync.Map }

func (s *store) Delete(k string) { s.m.Delete(k) }

var builderCache = &store{}

func main() {
	app := fiber.New()
	app.Delete("/cache", func(c *fiber.Ctx) error {
		builderCache.Delete("tasks")
		return c.SendStatus(204)
	})
	app.Listen(":8080")
}
