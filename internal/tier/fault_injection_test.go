package tier

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"s3proxy/internal/store"
)

// faultStore wraps a store.Store with injectable Put/Get/Delete failures for
// crash-consistency and fault-injection testing.
type faultStore struct {
	store.Store
	mu        sync.Mutex
	putErr    error
	getErr    error
	deleteErr error
	putCalls  atomic.Int64
	delCalls  atomic.Int64
}

func (f *faultStore) setPutErr(err error) {
	f.mu.Lock()
	f.putErr = err
	f.mu.Unlock()
}

func (f *faultStore) setDeleteErr(err error) {
	f.mu.Lock()
	f.deleteErr = err
	f.mu.Unlock()
}

func (f *faultStore) Put(ctx context.Context, key string, r io.Reader, size int64, contentType string, opts store.PutOptions) (store.ObjectInfo, error) {
	f.putCalls.Add(1)
	f.mu.Lock()
	err := f.putErr
	f.mu.Unlock()
	if err != nil {
		return store.ObjectInfo{}, err
	}
	return f.Store.Put(ctx, key, r, size, contentType, opts)
}

func (f *faultStore) Get(ctx context.Context, key string, rng store.Range) (store.GetResult, error) {
	f.mu.Lock()
	err := f.getErr
	f.mu.Unlock()
	if err != nil {
		return store.GetResult{}, err
	}
	return f.Store.Get(ctx, key, rng)
}

func (f *faultStore) Delete(ctx context.Context, key string) error {
	f.delCalls.Add(1)
	f.mu.Lock()
	err := f.deleteErr
	f.mu.Unlock()
	if err != nil {
		return err
	}
	return f.Store.Delete(ctx, key)
}

type errAfterNReader struct {
	data []byte
	pos  int
	fail int
	err  error
}

func (r *errAfterNReader) Read(p []byte) (int, error) {
	if r.pos >= r.fail {
		return 0, r.err
	}
	rem := r.fail - r.pos
	if len(p) > rem {
		p = p[:rem]
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}

func newFaultTestTier(t *testing.T, cfg Config) (*TieredStore, *faultStore, *faultStore) {
	t.Helper()
	hot := &faultStore{Store: store.NewMem("hot")}
	cold := &faultStore{Store: store.NewMem("cold")}
	tr, err := New([]store.Store{hot, cold}, cfg, t.TempDir()+"/tier.db")
	if err != nil {
		t.Fatalf("tier.New: %v", err)
	}
	t.Cleanup(func() { tr.Close() })
	return tr, hot, cold
}

func TestFaultPutObjectBackendFailureLeavesNoIndexEntry(t *testing.T) {
	tr, hot, _ := newFaultTestTier(t, Config{Hot: "hot", Cold: []string{"cold"}})
	hot.setPutErr(errors.New("injected disk I/O error"))

	_, err := tr.PutObject(context.Background(), "bkt", "k1", strings.NewReader("payload"), 7, PutOpts{})
	if err == nil {
		t.Fatal("expected PutObject to fail when hot pool Put returns error")
	}

	if _, _, err := tr.GetObject(context.Background(), "bkt", "k1", store.Range{Start: 0, End: -1}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after failed PutObject, got %v", err)
	}

	tr.mu.RLock()
	objCount := len(tr.idx)
	resCount := len(tr.res)
	tr.mu.RUnlock()
	if objCount != 0 || resCount != 0 {
		t.Fatalf("index leaked entries after failed PutObject: objs=%d res=%d", objCount, resCount)
	}
}

func TestFaultPutObjectMidStreamAbortAllowsCleanRetry(t *testing.T) {
	tr, _, _ := newFaultTestTier(t, Config{Hot: "hot", Cold: []string{"cold"}})
	body := []byte("0123456789abcdef-complete-payload")
	broken := &errAfterNReader{data: body, fail: 10, err: io.ErrUnexpectedEOF}

	if _, err := tr.PutObject(context.Background(), "bkt", "stream-key", broken, int64(len(body)), PutOpts{}); err == nil {
		t.Fatal("expected mid-stream aborted PutObject to fail")
	}

	if _, _, err := tr.GetObject(context.Background(), "bkt", "stream-key", store.Range{Start: 0, End: -1}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after mid-stream abort, got %v", err)
	}

	// Retry with full payload must succeed cleanly.
	put(t, tr, "bkt", "stream-key", string(body))
	if got := getBody(t, tr, "bkt", "stream-key"); got != string(body) {
		t.Fatalf("retry payload mismatch: got %q want %q", got, string(body))
	}
}

func TestFaultPutObjectConcurrentOverwriteDedupIntegrity(t *testing.T) {
	tr, _, _ := newFaultTestTier(t, Config{Hot: "hot", Cold: []string{"cold"}})
	payloads := []string{"alpha-payload-v1", "beta-payload-v2", "alpha-payload-v1"}

	var wg sync.WaitGroup
	errs := make(chan error, 24)
	for i := 0; i < 24; i++ {
		wg.Add(1)
		p := payloads[i%len(payloads)]
		go func(val string) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := tr.PutObject(ctx, "bkt", "shared-key", strings.NewReader(val), int64(len(val)), PutOpts{}); err != nil {
				errs <- err
			}
		}(p)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent PutObject failed: %v", err)
	}

	got := getBody(t, tr, "bkt", "shared-key")
	if got != "alpha-payload-v1" && got != "beta-payload-v2" {
		t.Fatalf("corrupted payload after concurrent overwrites: %q", got)
	}

	tr.mu.RLock()
	entry, ok := tr.idx["bkt/shared-key"]
	var refs int
	if ok && tr.res[entry.ID] != nil {
		refs = tr.res[entry.ID].Refs
	}
	tr.mu.RUnlock()
	if !ok || refs != 1 {
		t.Fatalf("expected single live key with refs=1, ok=%v refs=%d", ok, refs)
	}
}

func TestFaultTransferColdPutFailurePreservesHotCopy(t *testing.T) {
	tr, hot, cold := newFaultTestTier(t, Config{Hot: "hot", Cold: []string{"cold"}})
	e := put(t, tr, "bkt", "hot-key", "valuable-hot-bytes")

	cold.setPutErr(errors.New("injected cold S3 503"))
	if err := tr.transfer(context.Background(), e.ID, hot, cold); err == nil {
		t.Fatal("expected transfer to fail when cold pool Put fails")
	}

	tr.mu.RLock()
	pool := tr.res[e.ID].Pool
	tr.mu.RUnlock()
	if pool != "hot" {
		t.Fatalf("expected pool to remain hot after cold Put failure, got %q", pool)
	}
	if got := getBody(t, tr, "bkt", "hot-key"); got != "valuable-hot-bytes" {
		t.Fatalf("hot copy corrupted after failed transfer: got %q", got)
	}
}

func TestFaultTransferHotDeleteFailureStillServesFromCold(t *testing.T) {
	tr, hot, cold := newFaultTestTier(t, Config{Hot: "hot", Cold: []string{"cold"}})
	e := put(t, tr, "bkt", "cold-key", "migrated-cold-bytes")

	// Cold Put + index commit succeed, but sweeping the old hot copy fails.
	hot.setDeleteErr(fmt.Errorf("injected hot delete EBUSY"))
	_ = tr.transfer(context.Background(), e.ID, hot, cold)

	tr.mu.RLock()
	pool := tr.res[e.ID].Pool
	tr.mu.RUnlock()
	if pool != "cold" {
		t.Fatalf("expected pool to advance to cold after index commit, got %q", pool)
	}
	if got := getBody(t, tr, "bkt", "cold-key"); got != "migrated-cold-bytes" {
		t.Fatalf("cold copy unreadable after hot delete failure: got %q", got)
	}
}
