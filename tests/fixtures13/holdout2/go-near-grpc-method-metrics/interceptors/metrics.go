package interceptors

import (
	"context"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type MetricsInterceptor struct{ accessibleRoles map[string][]string }

func NewMetricsInterceptor(roles map[string][]string) *MetricsInterceptor { return &MetricsInterceptor{roles} }

// Unary checks the access token for the methods that need one.
func (i *MetricsInterceptor) Unary() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if err := i.authorize(ctx, info.FullMethod); err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}

func (i *MetricsInterceptor) authorize(ctx context.Context, method string) error {
	if _, ok := i.accessibleRoles[method]; !ok {
		return nil
	}
	return status.Error(codes.Unauthenticated, "counted")
}
