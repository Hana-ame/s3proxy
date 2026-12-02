package tier

import (
	"sync"
)

// lockTable is a refcounted mutex table. Entries are removed once the last
// holder or waiter unlocks, so a long-running proxy does not accumulate one
// mutex per key ever touched (the sync.Map predecessor did: millions of
// keys left millions of live mutexes).
type lockTable struct {
	mu    sync.Mutex
	locks map[string]*lockEntry
}

type lockEntry struct {
	mu   sync.Mutex
	refs int
}

// lock acquires the lock for name and returns the release func. The entry
// stays in the table while refs > 0: waiters increment refs BEFORE blocking
// on the mutex, so an entry is removed only when nobody holds or waits on
// it — a later lock for the same name can then never be racing a removal
// (which would split one logical lock into two mutexes).
func (lt *lockTable) lock(name string) func() {
	lt.mu.Lock()
	e := lt.locks[name]
	if e == nil {
		e = &lockEntry{}
		lt.locks[name] = e
	}
	e.refs++
	lt.mu.Unlock()

	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		lt.mu.Lock()
		e.refs--
		if e.refs == 0 {
			delete(lt.locks, name)
		}
		lt.mu.Unlock()
	}
}

// lockKey serializes mutations per lock name. Namespaces: "bucket/key" for
// name-layer ops (Put/Delete/Copy of one key) and the content id for
// resource-layer ops (register/transfer/refcount). Callers must never call
// it twice in one goroutine on the same name: the underlying mutex is not
// reentrant, and a promote deadlock built on that mistake is documented at
// promote.
func (t *TieredStore) lockKey(name string) func() {
	return t.keyLocks.lock(name)
}
