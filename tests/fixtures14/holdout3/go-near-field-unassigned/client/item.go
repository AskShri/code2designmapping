// Package client implements app.ItemService over HTTP for the command-line tool.
package client

import (
	"context"
	"net/http"
)

type ItemService struct{}

func (s *ItemService) FindItems(ctx context.Context) ([]string, error) {
	http.Get("https://api.example.com/items")
	return nil, nil
}
