package server

import (
	"context"
	"database/sql"
	"errors"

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

func Routes(db *sql.DB, key []byte) map[string]Handler {
	h := &H{db: db, key: key}
	routes := make(map[string]Handler)
	routes["orders.create"] = h.create()
	routes["orders.ping"] = h.ping()
	return routes
}

func (h *H) create() Handler {
	return func(ctx context.Context, d *amqp.Delivery) (any, error) {
		user, err := userFrom(d, h.key)
		if err != nil {
			return nil, err
		}
		_, err = h.db.ExecContext(ctx, "INSERT INTO orders (user_id) VALUES ($1)", user)
		return nil, err
	}
}

func (h *H) ping() Handler {
	return func(ctx context.Context, d *amqp.Delivery) (any, error) {
		return "pong", nil
	}
}
