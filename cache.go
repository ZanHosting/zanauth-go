package zanauth

import (
	"context"
	"sync"
	"time"
)

const (
	// cacheMaxAge limits how long discovery metadata and JWKS keys are cached, so keys
	// removed from ZanAuth's JWKS stop being accepted promptly.
	cacheMaxAge = 10 * time.Minute
	// cacheEnd is how long after its last good read a copy is used while it can't be read again.
	cacheEnd = 24 * time.Hour
	// refetchCooldown rate-limits early refetches for an unknown kid and retries after a failed fetch.
	refetchCooldown = time.Minute
	// fetchTimeout bounds a shared fetch that may outlive the caller that started it.
	fetchTimeout = 10 * time.Second
)

// cached stores a single value fetched from the issuer. At most one fetch runs
// at a time, and the mutex is released while it executes.
type cached[T any] struct {
	mu       sync.Mutex
	value    T
	has      bool
	fetched  time.Time
	tried    time.Time
	lastErr  error
	inflight chan struct{}
}

// get returns the cached value, refetching when it is older than cacheMaxAge or
// when wanted reports that it is missing something the caller needs. On a failed
// refetch, a cached value continues to be served until cacheEnd after its last good
// read; with no value to serve, callers receive that error until refetchCooldown elapses.
func (c *cached[T]) get(ctx context.Context, now func() time.Time, wanted func(T) bool, fetch func(context.Context) (T, error)) (T, error) {
	var zero T
	c.mu.Lock()
	for {
		t := now()
		usable := c.has && t.Sub(c.fetched) < cacheEnd
		satisfied := usable && (wanted == nil || wanted(c.value))
		if satisfied && t.Sub(c.fetched) < cacheMaxAge {
			break
		}
		if ch := c.inflight; ch != nil {
			if satisfied {
				break
			}
			c.mu.Unlock()
			select {
			case <-ch:
			case <-ctx.Done():
				return zero, newError(ErrNetworkError, "canceled while waiting for the issuer")
			}
			c.mu.Lock()
			continue
		}
		if !c.tried.IsZero() && t.Sub(c.tried) < refetchCooldown {
			if !usable {
				err := c.lastErr
				c.mu.Unlock()
				return zero, err
			}
			break
		}

		ch := make(chan struct{})
		c.inflight, c.tried = ch, t
		c.mu.Unlock()
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
		v, err := fetch(fetchCtx)
		cancel()
		c.mu.Lock()
		c.inflight, c.lastErr = nil, err
		close(ch)
		if err == nil {
			c.value, c.has, c.fetched = v, true, now()
		} else if !satisfied {
			c.mu.Unlock()
			return zero, err
		}
		break
	}
	v := c.value
	c.mu.Unlock()
	return v, nil
}
