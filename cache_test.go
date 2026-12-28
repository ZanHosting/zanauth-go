package zanauth

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestCacheWaitersShareAFailedFirstRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c cached[int]
		var reads atomic.Int32
		release := make(chan struct{})
		down := errors.New("issuer down")
		fetch := func(context.Context) (int, error) {
			reads.Add(1)
			<-release
			return 0, down
		}
		var wg sync.WaitGroup
		for range 16 {
			wg.Go(func() {
				if _, err := c.get(context.Background(), time.Now, nil, fetch); !errors.Is(err, down) {
					t.Errorf("got %v, want the shared failure", err)
				}
			})
		}
		synctest.Wait() // one read in flight, the other 15 waiting for it
		close(release)
		wg.Wait()
		if got := reads.Load(); got != 1 {
			t.Fatalf("expected 1 read, got %d", got)
		}

		// The next fetch waits for the one-minute cooldown (synctest advances the clock).
		time.Sleep(refetchCooldown - time.Second)
		if _, err := c.get(context.Background(), time.Now, nil, fetch); !errors.Is(err, down) || reads.Load() != 1 {
			t.Fatalf("within the limit: err=%v reads=%d", err, reads.Load())
		}
		time.Sleep(time.Second)
		if _, err := c.get(context.Background(), time.Now, nil, fetch); !errors.Is(err, down) || reads.Load() != 2 {
			t.Fatalf("after the limit: err=%v reads=%d", err, reads.Load())
		}
	})
}
