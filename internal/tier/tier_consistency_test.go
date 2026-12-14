package tier

import (
	"context"
	"strings"
	"testing"

	"s3proxy/internal/store"
)

func TestVerifyConsistencyCleanOrphanAndMissing(t *testing.T) {
	tr, hot, _, _ := newTestTier(t, Config{Hot: "hot", Cold: []string{"cold"}})
	e := put(t, tr, "bkt", "ok.txt", "hello-consistency")

	// 1. Clean state must be healthy.
	rep, err := tr.VerifyConsistency(context.Background())
	if err != nil {
		t.Fatalf("VerifyConsistency clean: %v", err)
	}
	if !rep.Healthy() {
		t.Fatalf("expected healthy report, got %+v", rep)
	}

	// 2. Inject an orphan blob directly into the hot pool.
	if _, err := hot.Put(context.Background(), "orphan-blob-id", strings.NewReader("stray"), 5, "application/octet-stream", store.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	repOrphan, err := tr.VerifyConsistency(context.Background())
	if err != nil {
		t.Fatalf("VerifyConsistency orphan: %v", err)
	}
	if len(repOrphan.OrphanInPool) != 1 || repOrphan.OrphanInPool[0].ID != "orphan-blob-id" {
		t.Fatalf("expected 1 orphan blob, got %+v", repOrphan.OrphanInPool)
	}

	// 3. Delete the indexed blob from hot pool to simulate silent backend loss.
	if err := hot.Delete(context.Background(), e.ID); err != nil {
		t.Fatal(err)
	}
	repMissing, err := tr.VerifyConsistency(context.Background())
	if err != nil {
		t.Fatalf("VerifyConsistency missing: %v", err)
	}
	if len(repMissing.MissingInPool) != 1 || repMissing.MissingInPool[0].ID != e.ID {
		t.Fatalf("expected 1 missing blob %q, got %+v", e.ID, repMissing.MissingInPool)
	}
}
