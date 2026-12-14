package tier

// Regression tests for 2026-12 security & durability hardening in s3proxy/internal/tier:
//   1. Corrupt SQLite index is quarantined via rename (.corrupt.*) rather than deleted,
//      preserving forensic recovery data while cleanly rebuilding.
//   2. Atomic commitObjectTxLocked rolls back on DB failure without leaving partial rows
//      or leaking unreferenced hot-pool objects.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"s3proxy/internal/store"
)

func TestAuditCorruptIndexQuarantinedNotDeleted(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "index.db")

	// Write garbage bytes so SQLite reports a corruption/not-a-database error.
	if err := os.WriteFile(statePath, []byte("not-a-valid-sqlite-database-header-corrupted"), 0o600); err != nil {
		t.Fatal(err)
	}

	hot := store.NewMem("hot")
	cold := store.NewMem("cold")
	tr, err := New([]store.Store{hot, cold}, Config{Hot: "hot", Cold: []string{"cold"}}, statePath)
	if err != nil {
		t.Fatalf("expected corrupt db to be quarantined and rebuilt, got err: %v", err)
	}
	defer tr.Close()

	// Verify a quarantined .corrupt.* file exists alongside the fresh index.db.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	foundQuarantine := false
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "index.db.corrupt.") {
			foundQuarantine = true
			break
		}
	}
	if !foundQuarantine {
		t.Fatalf("expected corrupt index to be quarantined as index.db.corrupt.*, entries=%v", entries)
	}
}

func TestAuditPutRollbackOnClosedDBLeavesNoHotOrphan(t *testing.T) {
	tr, hot, _, _ := newTestTier(t, Config{Hot: "hot", Cold: []string{"cold"}})
	if err := tr.CreateBucket(context.Background(), "bkt"); err != nil {
		t.Fatal(err)
	}

	// Close the SQLite handle to force commitObjectTxLocked to fail.
	if err := tr.db.Close(); err != nil {
		t.Fatal(err)
	}

	payload := "orphan-candidate"
	_, err := tr.PutObject(context.Background(), "bkt", "fail.txt", strings.NewReader(payload), int64(len(payload)), PutOpts{ContentType: "text/plain"})
	if err == nil {
		t.Fatal("expected PutObject to fail when SQLite DB is closed")
	}

	// Verify in-memory index was not mutated.
	tr.mu.RLock()
	_, exists := tr.idx["bkt/fail.txt"]
	tr.mu.RUnlock()
	if exists {
		t.Fatal("in-memory index must not contain failed object after DB transaction error")
	}

	// Verify hot pool has no leaked orphan object.
	pg, listErr := hot.List(context.Background(), "", "", 100)
	if listErr != nil {
		t.Fatal(listErr)
	}
	if len(pg.Entries) != 0 {
		t.Fatalf("expected 0 hot-pool objects after failed PutObject rollback, got %d", len(pg.Entries))
	}
}
