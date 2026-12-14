package main

import (
	"context"
	"net/http"

	"example.com/app/server"
)

type httpStore struct{}

func (h *httpStore) Items(ctx context.Context) ([]string, error) {
	http.Get("https://api.example.com/items")
	return nil, nil
}

func main() {
	server.New(&httpStore{}).Run()
}
