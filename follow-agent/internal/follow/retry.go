package follow

import (
	"context"
	"time"
)

const (
	initialBackoff    = time.Second
	maxBackoff        = 15 * time.Second
	healthyResetAfter = 30 * time.Second
)

// nextBackoff doubles prev up to maxBackoff. A zero prev starts a new series.
func nextBackoff(prev time.Duration) time.Duration {
	if prev <= 0 {
		return initialBackoff
	}
	return min(prev*2, maxBackoff)
}

// send delivers msg to an event loop, giving up once ctx ends and nobody reads ch.
func send[T any](ctx context.Context, ch chan<- T, msg T) {
	select {
	case ch <- msg:
	case <-ctx.Done():
	}
}
