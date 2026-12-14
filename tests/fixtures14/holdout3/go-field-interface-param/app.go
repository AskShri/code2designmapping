package app

import "context"

type Store interface {
	Items(ctx context.Context) ([]string, error)
}
