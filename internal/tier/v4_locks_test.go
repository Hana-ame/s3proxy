package tier

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

// S3-P0-1/P0-2/P0-3/P1-6 LOCK: verifies atomic If-None-Match: *, concurrent overwrite safety,
// and FlushTouches running outside t.mu.RLock without deadlocking concurrent writers.
func TestV4LocksConcurrentIfNoneMatchAndFlushTouches(t *testing.T) {
	// newTestTier 现在需要显式 Config，并由 t.Cleanup 负责关闭，不要再 defer Close。
	st, _, _, _ := newTestTier(t, Config{Hot: "hot", Cold: []string{"cold"}})
	ctx := context.Background()

	// 1. Atomic If-None-Match: * — out of 10 concurrent writers, exactly 1 must succeed.
	const workers = 10
	var okCount int32
	var conflictCount int32
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := st.PutObject(ctx, "lock-bucket", "atomic-key", bytes.NewReader([]byte("payload")), 7, PutOpts{
				IfNoneMatch: "*",
			})
			if err == nil {
				atomic.AddInt32(&okCount, 1)
			} else if errors.Is(err, ErrPreconditionFailed) {
				atomic.AddInt32(&conflictCount, 1)
			} else {
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	wg.Wait()
	if okCount != 1 || conflictCount != workers-1 {
		t.Fatalf("expected 1 success and %d ErrPreconditionFailed, got ok=%d conflict=%d", workers-1, okCount, conflictCount)
	}

	// 2. Concurrent overwrite + FlushTouches must not race or return spurious 404.
	var wg2 sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg2.Add(2)
		go func(idx int) {
			defer wg2.Done()
			body := []byte{byte('a' + idx), 'b', 'c'}
			if _, err := st.PutObject(ctx, "lock-bucket", "atomic-key", bytes.NewReader(body), int64(len(body)), PutOpts{}); err != nil {
				t.Errorf("overwrite failed: %v", err)
			}
		}(i)
		go func() {
			defer wg2.Done()
			st.FlushTouches()
		}()
	}
	wg2.Wait()
}
