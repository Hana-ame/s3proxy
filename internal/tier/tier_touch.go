package tier

import (
	"database/sql"
	"fmt"
	"log"
	"time"
)

func (t *TieredStore) clearDirtyObjTouch(fk string) {
	t.touchMu.Lock()
	delete(t.dirtyObjTouch, fk)
	t.touchMu.Unlock()
}

func (t *TieredStore) clearDirtyResTouch(id string) {
	t.touchMu.Lock()
	delete(t.dirtyResTouch, id)
	t.touchMu.Unlock()
}

// touch records an object read in memory and queues it for batched SQLite
// persistence (FlushTouches) instead of performing two synchronous SQLite
// writes while holding the global mutex on every GET.
func (t *TieredStore) touch(fk, id string) {
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	o, ok := t.idx[fk]
	if !ok {
		return
	}
	if now.After(o.LastAccess) {
		o.LastAccess = now
	}
	objTS := o.LastAccess
	updateRes := false
	var resTS time.Time
	if r, ok := t.res[id]; ok && now.After(r.LastAccess) {
		r.LastAccess = now
		resTS = now
		updateRes = true
	}

	t.touchMu.Lock()
	if t.dirtyObjTouch == nil {
		t.dirtyObjTouch = make(map[string]time.Time)
	}
	if prev, exists := t.dirtyObjTouch[fk]; !exists || objTS.After(prev) {
		t.dirtyObjTouch[fk] = objTS
	}
	if updateRes {
		if t.dirtyResTouch == nil {
			t.dirtyResTouch = make(map[string]time.Time)
		}
		if prev, exists := t.dirtyResTouch[id]; !exists || resTS.After(prev) {
			t.dirtyResTouch[id] = resTS
		}
	}
	t.touchMu.Unlock()
}

// FlushTouches persists queued read timestamps in a single SQLite transaction.
// Called periodically from Run() and once during Close().
func (t *TieredStore) FlushTouches() {
	t.touchMu.Lock()
	if len(t.dirtyObjTouch) == 0 && len(t.dirtyResTouch) == 0 {
		t.touchMu.Unlock()
		return
	}
	objs := t.dirtyObjTouch
	ress := t.dirtyResTouch
	t.dirtyObjTouch = make(map[string]time.Time)
	t.dirtyResTouch = make(map[string]time.Time)
	t.touchMu.Unlock()

	t.mu.RLock()
	db := t.db
	t.mu.RUnlock()
	if db == nil {
		return
	}
	err := flushTouchesTx(db, objs, ress)
	if err != nil {
		log.Printf("tier: flush touches: %v", err)
		t.requeueTouches(objs, ress)
	}
}

func flushTouchesTx(db *sql.DB, objs, ress map[string]time.Time) error {
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback()
	for fk, ts := range objs {
		s := tsString(ts)
		if _, err := tx.Exec(`UPDATE objects SET last_access = ? WHERE fk = ? AND last_access < ?`, s, fk, s); err != nil {
			return fmt.Errorf("obj %s: %w", fk, err)
		}
	}
	for id, ts := range ress {
		s := tsString(ts)
		if _, err := tx.Exec(`UPDATE resources SET last_access = ? WHERE id = ? AND last_access < ?`, s, id, s); err != nil {
			return fmt.Errorf("res %s: %w", shortID(id), err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

func (t *TieredStore) requeueTouches(objs, ress map[string]time.Time) {
	t.touchMu.Lock()
	defer t.touchMu.Unlock()
	if len(objs) > 0 {
		if t.dirtyObjTouch == nil {
			t.dirtyObjTouch = make(map[string]time.Time, len(objs))
		}
		for fk, ts := range objs {
			if prev, exists := t.dirtyObjTouch[fk]; !exists || ts.After(prev) {
				t.dirtyObjTouch[fk] = ts
			}
		}
	}
	if len(ress) > 0 {
		if t.dirtyResTouch == nil {
			t.dirtyResTouch = make(map[string]time.Time, len(ress))
		}
		for id, ts := range ress {
			if prev, exists := t.dirtyResTouch[id]; !exists || ts.After(prev) {
				t.dirtyResTouch[id] = ts
			}
		}
	}
}
