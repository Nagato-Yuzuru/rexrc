package follow

import (
	"context"
	"time"

	"github.com/cenkalti/backoff/v5"
)

// HealthyResetAfter is how long a stream or forward must stay up before
// its retry backoff resets to the initial delay.
const HealthyResetAfter = 30 * time.Second

const (
	initialBackoff = time.Second
	maxBackoff     = 15 * time.Second
)

// NewBackoff returns an exponential backoff starting at 1s, doubling up to 15s, with no jitter.
func NewBackoff() *backoff.ExponentialBackOff {
	bo := &backoff.ExponentialBackOff{
		InitialInterval:     initialBackoff,
		RandomizationFactor: 0,
		Multiplier:          2,
		MaxInterval:         maxBackoff,
	}
	bo.Reset()
	return bo
}

// send delivers msg to an event loop, giving up once ctx ends and nobody reads ch.
func send[T any](ctx context.Context, ch chan<- T, msg T) {
	select {
	case ch <- msg:
	case <-ctx.Done():
	}
}
