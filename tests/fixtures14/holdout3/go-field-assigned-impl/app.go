package app

import "context"

type ItemService interface {
	FindItems(ctx context.Context) ([]string, error)
}
