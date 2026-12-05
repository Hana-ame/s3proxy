package tier

import (
	"context"
	"log"
	"s3proxy/internal/store"
)

// sweepAll deletes the content id from every pool. Only releaseContent and
// sweepOrphans may call it: the caller must hold the content-id lock and
// have confirmed the resource row is gone, otherwise a concurrent
// re-registration of the same id (dedup) can have its fresh bytes deleted.
func (t *TieredStore) sweepAll(ctx context.Context, id string) {
	for _, p := range t.allPools() {
		if err := p.Delete(ctx, id); err != nil {
			log.Printf("tier: sweep %s %s: %v", p.Name(), id, err)
		}
	}
}

// releaseContent drops one reference of a content id and sweeps the bytes
// from every pool once the last reference is gone.
//
// The row is re-read and the sweep executed UNDER the content-id lock.
// Discovery background: the previous inline blocks decremented a row read
// under a DIFFERENT lock (the new content's) and swept without any lock, so
// a concurrent upload of the same bytes could re-register the id (fresh
// copy written to hot) while the sweep deleted "its" bytes — the new object
// 404'd forever, not even heal() could find the bytes. The lock serializes
// a re-registration behind our sweep; the re-read makes the decrement apply
// to the live row (a registration that slipped in earlier just bumps refs,
// and our decrement then lands correctly without sweeping).
func (t *TieredStore) releaseContent(ctx context.Context, id string) error {
	unlock := t.lockKey(id)
	defer unlock()

	t.mu.Lock()
	r, ok := t.res[id]
	if !ok {
		t.mu.Unlock()
		return nil
	}
	newRefs := r.Refs - 1
	if newRefs > 0 {
		cand := *r
		cand.Refs = newRefs
		if err := t.upsertResLocked(id, &cand); err != nil {
			t.mu.Unlock()
			return err
		}
		r.Refs = newRefs
		t.mu.Unlock()
		return nil
	}
	if err := t.delResLocked(id); err != nil {
		t.mu.Unlock()
		return err
	}
	delete(t.res, id)
	t.clearDirtyResTouch(id)
	t.mu.Unlock()
	t.sweepAll(ctx, id)
	return nil
}

// reconcileRefs recomputes every resource's refcount from the name layer
// and repairs mismatches (in memory + DB). Called at startup, before any
// concurrent traffic. Discovery background: a crash between the name-layer
// delete and the content release leaves a phantom ref (refs>0 with no key);
// pre-fix bugs left inflated refs and refs=0 rows. Both make bytes
// unreachable-but-kept (disk leak) or, worse, keep sweeping away from
// correct releases. Exact recounting makes refs provably correct again;
// rows left at 0 become sweep candidates for sweepOrphans.
//
// refs=-1 rows (index rebuild) are deliberately skipped: their count is
// unknowable from the name layer — a first-boot rebuild has NO name rows,
// so counting would flatten every row to 0 and the next sweepOrphans
// would delete every rebuilt byte from every pool. Discovery background:
// 2026-08 review — the flattening was verified end-to-end (rebuild, then
// restart, then RunOnce: all bytes swept); the -1 marker survives only
// because Rebuild skips this pass, and it must survive a restart too.
func (t *TieredStore) reconcileRefs() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	counts := make(map[string]int, len(t.idx))
	for _, o := range t.idx {
		counts[o.ID]++
	}
	for id, r := range t.res {
		want := counts[id]
		if r.Refs < 0 {
			if want > 0 {
				log.Printf("tier: reconcile refs %s: %d -> %d", shortID(id), r.Refs, want)
				cand := *r
				cand.Refs = want
				if err := t.upsertResLocked(id, &cand); err != nil {
					return err
				}
				r.Refs = want
			}
			continue
		}
		if r.Refs == want {
			continue
		}
		log.Printf("tier: reconcile refs %s: %d -> %d", shortID(id), r.Refs, want)
		cand := *r
		cand.Refs = want
		if err := t.upsertResLocked(id, &cand); err != nil {
			return err
		}
		r.Refs = want
	}
	return nil
}

// sweepOrphans reclaims bytes of resources with refs==0. Only the periodic
// scan calls it, and only a row that is STILL refs==0 under the content-id
// lock is swept — a concurrent registration of the same id either bumps the
// row before us (skipped) or blocks until our sweep finished. The content
// lock is held THROUGH sweepAll, exactly like releaseContent: dropping it
// before the deletes would let a registration land between the unlock and
// the completed sweep and have its fresh bytes deleted. Discovery
// background: 2026-08 review — a first version unlocked before sweepAll,
// opening that delete-sweep race on the orphan path (see
// TestReviewOrphanSweepRace). refs=-1 rows (index rebuild) are NEVER
// touched: their refcount is unknowable, and sweeping them would destroy
// the only copy of the bytes. Discovery background: code review — legacy/
// pre-fix states could leave refs=0 rows with bytes in the pools, and no
// mechanism reclaimed them.
func (t *TieredStore) sweepOrphans(ctx context.Context) {
	t.mu.RLock()
	orphans := make([]string, 0)
	for id, r := range t.res {
		if r.Refs == 0 {
			orphans = append(orphans, id)
		}
	}
	t.mu.RUnlock()
	for _, id := range orphans {
		unlock := t.lockKey(id)
		t.mu.Lock()
		r, ok := t.res[id]
		if !ok || r.Refs != 0 {
			t.mu.Unlock()
			unlock()
			continue
		}
		if err := t.delResLocked(id); err != nil {
			t.mu.Unlock()
			unlock()
			log.Printf("tier: orphan %s: %v", shortID(id), err)
			continue
		}
		delete(t.res, id)
		t.clearDirtyResTouch(id)
		t.mu.Unlock()
		t.sweepAll(ctx, id) // sweep under the content lock (see above)
		unlock()
		log.Printf("tier: swept orphan resource %s", shortID(id))
	}
}

// heal locates a content id in a pool other than the one the index records
// and repoints the resource row there. Called on a read miss after a crash
// interrupted a migration between index update and source deletion.
//
// Only the Pool field is flipped, and the live row is re-read under t.mu at
// write-back time. Discovery background: the old code copied the whole row
// lock-free and wrote the copy back wholesale — a concurrent PutObject
// bumping refs (or transfer/heal repointing) between copy and write-back
// got its change clobbered; a stale Refs=0 written back over a live object
// then made sweepOrphans destroy the bytes. This function deliberately
// does NOT take the content-id lock: it only mutates Pool under t.mu, and
// the same field is only ever touched under t.mu elsewhere.
func (t *TieredStore) heal(ctx context.Context, id string) (*resRow, error) {
	t.mu.RLock()
	cur, ok := t.res[id]
	curPool := ""
	if ok {
		curPool = cur.Pool
	}
	t.mu.RUnlock()
	if !ok {
		return nil, store.ErrNotFound
	}
	for _, p := range t.allPools() {
		if p.Name() == curPool {
			continue
		}
		if _, err := p.Head(ctx, id); err == nil {
			t.mu.Lock()
			live, ok := t.res[id]
			if ok {
				cand := *live
				cand.Pool = p.Name()
				err := t.upsertResLocked(id, &cand)
				if err == nil {
					live.Pool = cand.Pool
				}
				snap := *live
				t.mu.Unlock()
				return &snap, err
			}
			t.mu.Unlock()
		}
	}
	return nil, store.ErrNotFound
}
