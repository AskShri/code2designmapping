package web_test

import (
	"context"
	"testing"

	appweb "example.com/app/web"
)

// Server wraps the real server with test doubles, in the external test package.
type Server struct {
	*appweb.Server

	ItemService fakeItems
}

type fakeItems struct{}

func (fakeItems) FindItems(ctx context.Context) ([]string, error) { return []string{"x"}, nil }

func MustOpenServer(tb testing.TB) *Server {
	s := &Server{Server: appweb.NewServer()}
	s.Server.ItemService = s.ItemService
	return s
}
