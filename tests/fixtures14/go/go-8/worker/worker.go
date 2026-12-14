package worker

// Subscriber is implemented by the broker adapters.
type Subscriber interface {
	Listen(queue string) error
}
