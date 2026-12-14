package handlers

import (
	"context"
	"database/sql"
	"errors"

	"example.com/md/server"
	"github.com/golang-jwt/jwt/v5"
	amqp "github.com/rabbitmq/amqp091-go"
)

type H struct {
	db  *sql.DB
	key []byte
}

func userFrom(d *amqp.Delivery, key []byte) (string, error) {
	tok, err := jwt.Parse(string(d.Headers["token"].(string)), func(t *jwt.Token) (any, error) { return key, nil })
	if err != nil {
		return "", err
	}
	if !tok.Valid {
		return "", errors.New("invalid token")
	}
	sub, _ := tok.Claims.GetSubject()
	return sub, nil
}

func Routes(db *sql.DB, key []byte) map[string]server.Handler {
	h := &H{db: db, key: key}
	routes := make(map[string]server.Handler)
	routes["orders.create"] = h.create()
	routes["orders.ping"] = h.ping()
	return routes
}

func (h *H) create() server.Handler {
	return func(ctx context.Context, d *amqp.Delivery) (any, error) {
		user, err := userFrom(d, h.key)
		if err != nil {
			return nil, err
		}
		_, err = h.db.ExecContext(ctx, "INSERT INTO orders (user_id) VALUES ($1)", user)
		return nil, err
	}
}

func (h *H) ping() server.Handler {
	return func(ctx context.Context, d *amqp.Delivery) (any, error) {
		return "pong", nil
	}
}

func BillingRoutes(db *sql.DB) map[string]server.Handler {
	h := &H{db: db}
	routes := make(map[string]server.Handler)
	routes["invoices.issue"] = h.issue()
	return routes
}

func (h *H) issue() server.Handler {
	return func(ctx context.Context, d *amqp.Delivery) (any, error) {
		_, err := h.db.ExecContext(ctx, "INSERT INTO invoices (total) VALUES ($1)", d.Body)
		return nil, err
	}
}
