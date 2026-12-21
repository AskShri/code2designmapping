package main

import (
	"context"
	"net/url"

	sq "github.com/Masterminds/squirrel"
	"github.com/gofiber/fiber/v2"
	"github.com/jackc/pgx/v5/pgxpool"
)

const usersTable = "users"

var (
	pool *pgxpool.Pool
	psql = sq.StatementBuilder.PlaceholderFormat(sq.Dollar)
)

func getUser(ctx context.Context, id string) (string, error) {
	sql, args, err := psql.Select("email").From(usersTable).Where(sq.Eq{"id": id}).ToSql()
	if err != nil {
		return "", err
	}
	var email string
	err = pool.QueryRow(ctx, sql, args...).Scan(&email)
	return email, err
}

func archive(ctx context.Context) error {
	sql, args, err := psql.Insert("tasks_archive").Columns("id", "title").Select(sq.Select("id", "title").From("tasks").Where("done")).ToSql()
	if err != nil {
		return err
	}
	_, err = pool.Exec(ctx, sql, args...)
	return err
}

func listQuery() sq.SelectBuilder {
	q := psql.Select("id").From("projects")
	return q
}

func cleanQuery(raw string) string {
	q, _ := url.ParseQuery(raw)
	q.Del("debug")
	h := headerSet{}
	q = h.Join("members").Update("cache")
	return q.Encode()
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
	app.Post("/archive", func(c *fiber.Ctx) error { return archive(c.Context()) })
	app.Get("/clean", func(c *fiber.Ctx) error { return c.SendString(cleanQuery(c.Query("q"))) })
	app.Listen(":8080")
}
