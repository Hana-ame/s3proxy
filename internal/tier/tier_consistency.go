package tier

import (
	"context"
	"sort"

	"s3proxy/internal/store"
)

// RefMismatch records a discrepancy between SQLite/in-memory resource refcount
// and the actual number of objects pointing to that content ID.
type RefMismatch struct {
	ID       string
	Recorded int
	Actual   int
}

// PoolEntryRef identifies a single content blob inside a storage pool.
type PoolEntryRef struct {
	Pool string
	ID   string
}

// ConsistencyReport summarizes a non-destructive audit comparing the SQLite
// index against all configured hot and cold storage pools.
type ConsistencyReport struct {
	CheckedObjects   int
	CheckedResources int
	MissingInPool    []PoolEntryRef
	OrphanInPool     []PoolEntryRef
	RefMismatches    []RefMismatch
}

// Healthy reports whether zero discrepancies were detected.
func (r ConsistencyReport) Healthy() bool {
	return len(r.MissingInPool) == 0 && len(r.OrphanInPool) == 0 && len(r.RefMismatches) == 0
}

// VerifyConsistency audits the in-memory/SQLite index against every configured
// hot and cold pool without mutating state.
func (t *TieredStore) VerifyConsistency(ctx context.Context) (ConsistencyReport, error) {
	// Snapshot index state under read lock so pool listing never blocks writers.
	t.mu.RLock()
	resSnap := make(map[string]resRow, len(t.res))
	for id, row := range t.res {
		if row != nil {
			resSnap[id] = *row
		}
	}
	actualRefs := make(map[string]int, len(t.res))
	objCount := len(t.idx)
	for _, o := range t.idx {
		if o != nil {
			actualRefs[o.ID]++
		}
	}
	t.mu.RUnlock()

	report := ConsistencyReport{
		CheckedObjects:   objCount,
		CheckedResources: len(resSnap),
	}

	// 1. Check refcounts
	for id, row := range resSnap {
		act := actualRefs[id]
		if row.Refs >= 0 && row.Refs != act {
			report.RefMismatches = append(report.RefMismatches, RefMismatch{
				ID:       id,
				Recorded: row.Refs,
				Actual:   act,
			})
		}
	}

	// 2. List all pools and cross-check presence vs orphans
	poolContents := make(map[string]map[string]bool)
	for _, p := range t.allPools() {
		seen := make(map[string]bool)
		startAfter := ""
		for {
			pg, err := p.List(ctx, "", startAfter, 1000)
			if err != nil {
				if err == store.ErrNotFound {
					break
				}
				return report, err
			}
			for _, e := range pg.Entries {
				seen[e.Key] = true
			}
			if !pg.IsTruncated || len(pg.Entries) == 0 {
				break
			}
			startAfter = pg.Entries[len(pg.Entries)-1].Key
		}
		poolContents[p.Name()] = seen
	}

	for id, row := range resSnap {
		if !poolContents[row.Pool][id] {
			report.MissingInPool = append(report.MissingInPool, PoolEntryRef{Pool: row.Pool, ID: id})
		}
	}
	for poolName, ids := range poolContents {
		for id := range ids {
			if _, ok := resSnap[id]; !ok {
				report.OrphanInPool = append(report.OrphanInPool, PoolEntryRef{Pool: poolName, ID: id})
			}
		}
	}

	sort.Slice(report.MissingInPool, func(i, j int) bool {
		if report.MissingInPool[i].Pool != report.MissingInPool[j].Pool {
			return report.MissingInPool[i].Pool < report.MissingInPool[j].Pool
		}
		return report.MissingInPool[i].ID < report.MissingInPool[j].ID
	})
	sort.Slice(report.OrphanInPool, func(i, j int) bool {
		if report.OrphanInPool[i].Pool != report.OrphanInPool[j].Pool {
			return report.OrphanInPool[i].Pool < report.OrphanInPool[j].Pool
		}
		return report.OrphanInPool[i].ID < report.OrphanInPool[j].ID
	})
	sort.Slice(report.RefMismatches, func(i, j int) bool {
		return report.RefMismatches[i].ID < report.RefMismatches[j].ID
	})

	return report, nil
}
