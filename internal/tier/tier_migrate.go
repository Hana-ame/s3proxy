// Package tier — background tiering scheduler, promotion, and inter-pool transfer.
package tier

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"time"

	"s3proxy/internal/store"
)

// ---------------------------------------------------------------------------
// migration (buffer drain)

// Run drives the migration loop until ctx is cancelled.
func (t *TieredStore) Run(ctx context.Context, interval time.Duration) {
	t.promoMu.Lock()
	if t.closed {
		t.promoMu.Unlock()
		return
	}
	t.bgWG.Add(1)
	t.promoMu.Unlock()
	defer t.bgWG.Done()

	runCtx, runCancel := context.WithCancel(t.stopCtx)
	defer runCancel()
	stopBridge := context.AfterFunc(ctx, runCancel)
	defer stopBridge()

	t.bgWG.Add(1)
	go func() {
		defer t.bgWG.Done()
		ft := time.NewTicker(30 * time.Second)
		defer ft.Stop()
		for {
			select {
			case <-runCtx.Done():
				t.FlushTouches()
				return
			case <-ft.C:
				t.FlushTouches()
			}
		}
	}()

	// Pool temp cleanup, best-effort, on EVERY pool that implements it
	// (hot + colds; MemStore has no sweep). Both backends implement
	// RemoveStaleTemps: local sweeps its disk, s3store lists+deletes the
	// "tmp/" prefix (the shape gate store.IsTierTmpName keeps user objects
	// in a bucket literally named "tmp" safe). On the HOT pool this
	// reclaims interrupted upload staging ("tmp/<hex>") and promote
	// leftovers ("<64hex>.tmp" at the local root); on COLD pools it
	// reclaims interrupted migration leftovers of the same shapes (a
	// process kill mid-transfer leaves "<id>.tmp" on the cold local pool,
	// which previously accumulated forever — only Rebuild reclaimed it).
	// Finalized "<id>" orphans are NEVER age-swept: on a live index they
	// are referenced resources, so only the index (Rebuild) decides their
	// fate. Discovery background: killed PUTs leave staging files forever;
	// an old deployment accumulated tens of GB before anyone noticed.
	// Stops with ctx so a graceful shutdown does not keep touching a
	// closed pool.
	//
	// The age is NOT the scan interval: a staging key is only cleared once
	// it has been untouched for tmpCleanupAge, and an in-flight upload's
	// key keeps its mtime fresh as bytes stream in. Passing the interval
	// (the old behavior, discovered 2026-08 review) deleted the staging
	// file of any upload slower than one scan period (multi-GB uploads
	// over slow links finish well beyond 1h), killing the transfer
	// mid-body.
	type tempCleaner interface{ RemoveStaleTemps(time.Duration) error }
	var names []string
	var sweepers []tempCleaner
	for _, p := range append(t.colds(), t.hot()) {
		if c, ok := p.(tempCleaner); ok {
			names = append(names, p.Name())
			sweepers = append(sweepers, c)
		}
	}
	if len(sweepers) > 0 {
		t.bgWG.Add(1)
		go func() {
			defer t.bgWG.Done()
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-runCtx.Done():
					return
				case <-ticker.C:
					for i, s := range sweepers {
						if err := s.RemoveStaleTemps(tmpCleanupAge); err != nil {
							log.Printf("tier: temp cleanup %s: %v", names[i], err)
						}
					}
				}
			}
		}()
	}
	// Poller runs on its own goroutine — it is an endless loop and must
	// not block the migration loop below (a synchronous call here froze
	// RunOnce forever, caught by the auto-pause test).
	t.bgWG.Add(1)
	go func() {
		defer t.bgWG.Done()
		t.pollControl(runCtx)
	}()
	ticks := time.NewTicker(interval)
	defer ticks.Stop()
	// Log the pause state once per transition, not every tick.
	pausedLogged := false
	for {
		select {
		case <-runCtx.Done():
			return
		case <-ticks.C:
			if !t.autoOn.Load() {
				if !pausedLogged {
					log.Printf("tier: auto migration paused by control (auto_enabled=0)")
					pausedLogged = true
				}
				continue
			}
			pausedLogged = false
			t.RunOnce()
		}
	}
}

// RunOnce evaluates the tiering policy once at the RESOURCE granularity:
// drains the hot pool down to the idle threshold and/or the byte quota,
// oldest-accessed first. Policy knobs come from the control overrides when
// present, else from Config (control rows are deleted to revert).
func (t *TieredStore) RunOnce() {
	// Bound the whole pass and honor store shutdown.
	baseCtx := t.stopCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(baseCtx, runOnceTimeout)
	defer cancel()

	// Reclaim bytes whose refcount reached 0 without a sweep (crash
	// windows, legacy states) before the migration pass below.
	t.sweepOrphans(ctx)

	ov := t.ov.Load()
	coldAfter := t.cfg.ColdAfter
	maxHot := t.cfg.MaxHotBytes
	if ov != nil {
		if ov.ColdAfter != nil {
			coldAfter = *ov.ColdAfter
		}
		if ov.MaxHotBytes != nil {
			maxHot = *ov.MaxHotBytes
		}
	}
	t.mu.RLock()
	now := t.now()
	var hotIDs []string
	var hotBytes int64
	for id, r := range t.res {
		if r.Pool != t.cfg.Hot {
			continue
		}
		hotIDs = append(hotIDs, id)
		hotBytes += r.Size
	}
	idle := make(map[string]bool)
	for _, id := range hotIDs {
		r := t.res[id]
		if coldAfter > 0 && now.Sub(r.LastAccess) >= coldAfter {
			idle[id] = true
			hotBytes -= r.Size
		}
	}
	quota := make(map[string]bool)
	if maxHot > 0 {
		sort.Slice(hotIDs, func(i, j int) bool {
			ri, rj := t.res[hotIDs[i]], t.res[hotIDs[j]]
			if ri.LastAccess.Equal(rj.LastAccess) {
				return hotIDs[i] < hotIDs[j]
			}
			return ri.LastAccess.Before(rj.LastAccess)
		})
		for _, id := range hotIDs {
			if hotBytes <= maxHot {
				break
			}
			if idle[id] {
				continue // already scheduled via idle path
			}
			r := t.res[id]
			hotBytes -= r.Size
			quota[id] = true
		}
	}
	candidates := make([]string, 0, len(idle)+len(quota))
	for id := range idle {
		candidates = append(candidates, id)
	}
	for id := range quota {
		candidates = append(candidates, id)
	}
	sort.Strings(candidates)
	t.mu.RUnlock()

	for _, id := range candidates {
		target := t.nextCold()
		if target == nil {
			log.Printf("tier: no cold pool configured, skip %s", shortID(id))
			return
		}
		from := t.hot()
		if err := t.transfer(ctx, id, from, target); err != nil {
			log.Printf("tier: migrate %s %s->%s: %v", shortID(id), from.Name(), target.Name(), err)
			continue
		}
		log.Printf("tier: moved %s %s -> %s", shortID(id), from.Name(), target.Name())
	}
}

// nextCold picks the drain target round-robin across all cold pools.
func (t *TieredStore) nextCold() store.Store {
	colds := t.colds()
	if len(colds) == 0 {
		return nil
	}
	i := t.rr.Add(1) - 1
	return colds[i%uint64(len(colds))]
}

// startPromote launches a background read-through promotion at most once
// per in-flight content id. Concurrent cold reads of the same object
// collapse onto the single transfer instead of each spawning a goroutine
// (and a full byte copy) of their own — without this, a cold bucket read
// storm piles up as many transfers as requests, all re-copying the same
// bytes before the row flip serializes them. A finished (success or
// failure) promote clears the mark, so the next read retries.
func (t *TieredStore) startPromote(ctx context.Context, id string) {
	t.promoMu.Lock()
	if t.closed || t.promoBusy[id] {
		t.promoMu.Unlock()
		return
	}
	t.promoBusy[id] = true
	t.bgWG.Add(1)
	t.promoMu.Unlock()
	promCtx := t.stopCtx
	if promCtx == nil {
		promCtx = ctx
	}
	go func() {
		defer t.bgWG.Done()
		defer func() {
			t.promoMu.Lock()
			delete(t.promoBusy, id)
			t.promoMu.Unlock()
		}()
		t.promote(promCtx, id)
	}()
}

// promote moves a cold resource back to hot after it was served,
// impersonating a cache read-through. Must NOT hold any key lock here:
// transfer() takes the content-id lock itself and lockKey is not reentrant
// (a second lock on the same id in this goroutine would deadlock forever —
// this exact bug shipped once; see git history of promote).
func (t *TieredStore) promote(ctx context.Context, id string) {
	t.mu.RLock()
	r, ok := t.res[id]
	curPool := ""
	if ok {
		curPool = r.Pool
	}
	t.mu.RUnlock()
	if !ok || curPool == t.cfg.Hot {
		return
	}
	from, ok := t.pools[curPool]
	if !ok {
		// The row points at a pool the config no longer has; nothing to
		// move from. heal on the next read will repoint it. Discovery
		// background: 2026-08 review — a nil from here panicked transfer.
		log.Printf("tier: promote %s: pool %q no longer configured", shortID(id), curPool)
		return
	}
	if err := t.transfer(ctx, id, from, t.hot()); err != nil {
		log.Printf("tier: promote %s: %v", shortID(id), err)
	}
}

// transfer moves a resource between pools: copy, flip the resource row,
// drop the source. The row flip happens only after the target holds a
// complete copy, so readers always find valid bytes. A concurrent
// zero-refcount release serializes on the content-id lock; the re-check
// below prevents moving a resource that was deleted meanwhile.
func (t *TieredStore) transfer(ctx context.Context, id string, from, to store.Store) error {
	if from.Name() == to.Name() {
		// Never copy a resource onto itself: the final from.Delete below
		// removes the ONLY copy — the row survives pointing at the pool,
		// reads 404 forever, heal() probes every other pool and finds
		// nothing (verified data loss; see TestReviewTransferSamePool).
		// Config rejects hot∈cold at startup; this guard keeps the
		// invariant local for any future caller that builds a transfer
		// from untrusted pool names.
		return fmt.Errorf("transfer %s: source and target pool are both %q", shortID(id), from.Name())
	}

	t.mu.RLock()
	r, ok := t.res[id]
	curPool := ""
	origETag := ""
	if ok {
		curPool = r.Pool
		origETag = r.ETag
	}
	t.mu.RUnlock()
	if !ok || curPool != from.Name() {
		return nil // gone or already moved
	}

	if err := to.EnsureBucket(ctx, "data"); err != nil {
		return err
	}
	res, err := from.Get(ctx, id, store.Range{Start: 0, End: -1})
	if err != nil {
		return err
	}
	defer res.Body.Close()
	etagOpt := origETag
	if etagOpt == "" {
		etagOpt = res.Info.ETag
	}
	info, err := to.Put(ctx, id, res.Body, res.Info.Size, res.Info.ContentType, store.PutOptions{
		ETag:         etagOpt,
		StorageClass: res.Info.StorageClass,
	})
	if err != nil {
		return err
	}

	unlock := t.lockKey(id)
	defer unlock()
	// Re-check under the id lock: a concurrent PutObject registered a NEW
	// resource for the same id, or the resource was released; do not
	// repoint the row or delete the fresh copy.
	t.mu.Lock()
	cur, ok := t.res[id]
	if !ok {
		// Resource released while we copied: the release path's sweepAll
		// ran under the content lock BEFORE our copy landed here (the
		// copy is written without any lock), so the bytes we just
		// finished at `to` have no row, no refcount and no cleanup path
		// (sweepOrphans enumerates rows only) — they would linger on the
		// pool forever. Delete them now, still under the content lock: a
		// concurrent re-registration of the same id cannot have bytes
		// here (fresh writes go to hot; the lock serializes it behind
		// this delete). Discovery background: 2026-08 review, second
		// pass — the old comment claimed the releasing path "already
		// swept ... our copy included", which only holds when the sweep
		// ran AFTER the copy; a release racing the copy phase leaked one
		// copy per race (TestReviewTransferReleaseRaceOrphan).
		t.mu.Unlock()
		if err := to.Delete(ctx, id); err != nil && !errors.Is(err, store.ErrNotFound) {
			log.Printf("tier: transfer %s: cleanup orphan copy at %s: %v", shortID(id), to.Name(), err)
		}
		return nil
	}
	if cur.Pool != from.Name() {
		// A concurrent PutObject/transfer repointed the row while we
		// copied. Our fresh copy at `to` is unreferenced — delete it so
		// it does not linger forever (the row is LIVE, so sweepOrphans
		// never touches it; heal probes the row's own pool first and
		// finds the canonical copy, never the stray). Discovery
		// background: 2026-08 review — the old comment promised "the
		// next zero-refcount sweep removes it", which only happens when
		// the resource dies; a busy store leaked a copy per race.
		// Exception: if the row already points at `to`, our copy IS (or
		// overwrote) the live copy — deleting it would be data loss.
		curPool := cur.Pool
		toName := to.Name()
		t.mu.Unlock()
		if curPool != toName {
			if err := to.Delete(ctx, id); err != nil && !errors.Is(err, store.ErrNotFound) {
				log.Printf("tier: transfer %s: cleanup stray copy at %s: %v", shortID(id), toName, err)
			}
		}
		return nil
	}
	cand := *cur
	cand.Pool = to.Name()
	if info.Size > 0 {
		cand.Size = info.Size
	}
	if cand.ETag == "" && info.ETag != "" {
		cand.ETag = info.ETag
	}
	err = t.upsertResLocked(id, &cand)
	if err == nil {
		*cur = cand
	}
	t.mu.Unlock()
	if err != nil {
		return err
	}
	return from.Delete(ctx, id)
}
