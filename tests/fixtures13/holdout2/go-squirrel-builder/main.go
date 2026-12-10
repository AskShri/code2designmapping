package main

import (
	"context"

	sq "github.com/Masterminds/squirrel"
	"github.com/gofiber/fiber/v2"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	pool *pgxpool.Pool
	psql = sq.StatementBuilder.PlaceholderFormat(sq.Dollar)
)

func getUser(ctx context.Context, id string) (string, error) {
	sql, args, err := psql.Select("email").From("users").Where(sq.Eq{"id": id}).ToSql()
	if err != nil {
		return "", err
	}
	var email string
	err = pool.QueryRow(ctx, sql, args...).Scan(&email)
	return email, err
}

func createTask(ctx context.Context, title string) error {
	sql, args, err := psql.Insert("tasks").Columns("title").Values(title).ToSql()
	if err != nil {
		return err
	}
	_, err = pool.Exec(ctx, sql, args...)
	return err
}

func main() {
	pool, _ = pgxpool.New(context.Background(), "postgres://localhost/app")
	app := fiber.New()
	app.Get("/users/:id", func(c *fiber.Ctx) error {
		e, err := getUser(c.Context(), c.Params("id"))
		if err != nil {
			return err
		}
		return c.SendString(e)
	})
	app.Post("/tasks", func(c *fiber.Ctx) error {
		return createTask(c.Context(), string(c.Body()))
	})
	app.Listen(":8080")
}
