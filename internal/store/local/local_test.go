package local

// Plugin-level tests; the HTTP adapter tests live in cmd/s3-store.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"s3proxy/internal/store"
)

func TestTraversalRejected(t *testing.T) {
	// Discovery background: found during a code review of the original
	// s3-store, where a PUT "/bucket/../escape" could write outside the
	// data root. The HTTP adapter cannot rely on the net/http path cleaner
	// (it normalizes literal ".." away before the handler sees it), so the
	// plugin itself must reject such keys — this matters in-process, where
	// the tier hands over arbitrary keys.
	s, err := New("local", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, bad := range []string{"b/../escape", "b/./x", "b//x", "/abs", `b\win`, "b/\x00nul"} {
		if _, err := s.Put(ctx, bad, strings.NewReader("x"), 1, "", store.PutOptions{}); err == nil {
			t.Fatalf("key %q accepted", bad)
		}
		if _, err := s.Get(ctx, bad, store.Range{}); err == nil {
			t.Fatalf("key %q readable", bad)
		}
	}
	if err := s.EnsureBucket(ctx, "ok-bucket"); err != nil {
		t.Fatalf("valid bucket rejected: %v", err)
	}
}

// TestEmptyObjectGet — a full GET of a 0-byte object must succeed with an
// empty body.
//
// Discovery background: found during the 2026-08 review. local.Get
// resolved the open-ended range {0,-1} down to end=size-1=-1 and then
// rejected start(0) > end(-1) as an invalid range, so every GET of an
// empty object returned an error that the tier surfaced as 500 — while
// MemStore served it fine. Fix: size==0 returns an empty body before the
// range math.
func TestEmptyObjectGet(t *testing.T) {
	s, err := New("local", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := s.Put(ctx, "b/k", strings.NewReader(""), 0, "application/octet-stream", store.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, "b/k", store.Range{Start: 0, End: -1})
	if err != nil {
		t.Fatalf("empty-object GET failed: %v", err)
	}
	defer got.Body.Close()
	buf := make([]byte, 4)
	n, err := got.Body.Read(buf)
	if n != 0 || err == nil {
		t.Fatalf("empty body served %d bytes (%v)", n, err)
	}
	if got.Info.Size != 0 {
		t.Fatalf("info size = %d", got.Info.Size)
	}
}

func TestPutGetDeleteRoundTrip(t *testing.T) {
	s, err := New("local", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	info, err := s.Put(ctx, "b/k.txt", strings.NewReader("hello world"), 11, "text/plain", store.PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if info.ETag == "" || info.Size != 11 {
		t.Fatalf("put info: %+v", info)
	}
	got, err := s.Get(ctx, "b/k.txt", store.Range{Start: 6, End: -1})
	if err != nil {
		t.Fatal(err)
	}
	defer got.Body.Close()
	if got.Span.Start != 6 || got.Span.End != 10 {
		t.Fatalf("span: %+v", got.Span)
	}
	buf := make([]byte, 16)
	n, _ := got.Body.Read(buf)
	if string(buf[:n]) != "world" {
		t.Fatalf("range read got %q", buf[:n])
	}
	if err := s.Delete(ctx, "b/k.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Head(ctx, "b/k.txt"); err != store.ErrNotFound {
		t.Fatalf("head after delete: %v", err)
	}
}

// TestRemoveStaleTempsStagingFiles — interrupted writes leave staging
// files; the sweep must delete only those older than the age, keep
// in-flight ones (fresh mtime) and never touch real objects or sidecars.
// The staging shapes live under "tmp/" (the tier's content-hash namespace,
// see store.IsTierTmpName): an in-flight write is "tmp/<nonce>.tmp". A real
// object whose key merely ends in ".tmp" (e.g. "b/raw.tmp", any bucket)
// must survive even when untouched for longer than the age.
//
// Discovery background: 2026-08 review — the sweeps existed (tier.Run calls
// RemoveStaleTemps) but had no test locking the age semantics; an earlier
// version deleted any ".tmp" file regardless of age, killing the staging
// file of uploads slower than one sweep period (see the tmpCleanupAge
// comments in tier.go and main.go). A later review found the store-wide
// ".tmp" suffix match could sweep a real user object named "foo.tmp" in any
// bucket on local pools (S3 pools never had the hazard); the match is now
// restricted to the tier staging shapes.
func TestRemoveStaleTempsStagingFiles(t *testing.T) {
	s, err := New("local", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := s.Put(ctx, "b/k", strings.NewReader("data"), 4, "", store.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	// A real object named "*.tmp" in a regular bucket: the narrowed sweep
	// must never match it, no matter how old it is.
	if _, err := s.Put(ctx, "b/raw.tmp", strings.NewReader("user data"), 9, "", store.PutOptions{}); err != nil {
		t.Fatal(err)
	}

	root := s.root
	nonce := strings.Repeat("a", 32) // tier.newTmpKey: 16 random bytes -> 32 hex
	stale := root + "/tmp/" + nonce + store.TmpSuffix
	fresh := root + "/tmp/" + strings.Repeat("b", 32) + store.TmpSuffix
	for _, p := range []string{stale, fresh} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("partial"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}

	if err := s.RemoveStaleTemps(24 * time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale tmp survived: %v", err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatalf("fresh tmp was deleted: %v", err)
	}
	if got, err := s.Get(ctx, "b/k", store.Range{}); err != nil {
		t.Fatalf("real object damaged: %v", err)
	} else {
		got.Body.Close()
	}
	if _, err := s.Head(ctx, "b/k"); err != nil {
		t.Fatalf("sidecar damaged: %v", err)
	}
	if _, err := s.Head(ctx, "b/raw.tmp"); err != nil {
		t.Fatalf("user object named \"*.tmp\" swept: %v", err)
	}
}

// TestRemoveStaleTempsPromoteLeftover — a promote transfer writes content
// ids at the pool ROOT (bare key = id, see tier.transfer); an interrupted
// write leaves "<id>.tmp" there. The sweep must reclaim it by age, but must
// never touch the FINALIZED "<id>" itself (a live resource — its file mtime
// is the migration time, so an old object legitimately looks "stale"), nor
// a non-hex ".tmp" file that happens to sit at the root.
//
// Discovery background: 2026-08 review — when the sweep was narrowed from
// "any *.tmp store-wide" to the tier staging shapes, the root-level
// "<id>.tmp" promote leftover needed an explicit branch: it is neither
// under "tmp/" nor a user object, and content ids live at the root (the
// local pool has no "data/" prefix). Matching it via the shared shape gate
// requires the ".tmp" suffix so a finalized "<id>" is never swept.
func TestRemoveStaleTempsPromoteLeftover(t *testing.T) {
	s, err := New("local", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	id := strings.Repeat("c", 64)
	// The live resource: transferred bytes finalized at the root. Its file
	// mtime is the migration time, so it MUST survive even when "old".
	if _, err := s.Put(ctx, id, strings.NewReader("content"), 7, "", store.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	root := s.root
	leftover := root + "/" + id + store.TmpSuffix
	rootTmp := root + "/notes.tmp" // non-hex root file: not a staging shape
	for _, p := range []string{leftover, rootTmp} {
		if err := os.WriteFile(p, []byte("partial"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-48 * time.Hour)
	for _, p := range []string{leftover, rootTmp} {
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}

	if err := s.RemoveStaleTemps(24 * time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(leftover); !os.IsNotExist(err) {
		t.Fatalf("root-level promote leftover survived: %v", err)
	}
	if _, err := os.Stat(rootTmp); err != nil {
		t.Fatalf("non-staging root file deleted: %v", err)
	}
	if _, err := s.Head(ctx, id); err != nil {
		t.Fatalf("live root-level resource swept: %v", err)
	}
}

// TestRemoveStaleTempsFinalizedStaging — the tier streams writes to
// "tmp/<nonce>.tmp" (nonce = 32 hex chars, tier.newTmpKey), renames them to
// "tmp/<nonce>" (no suffix) and then either consumes them (rename to the
// content id) or deletes them (dedup hit / bad digest). A crash or a failed
// delete between those steps leaves "tmp/<nonce>" behind with NO ".tmp"
// suffix — the old suffix-only sweep never saw it and the bytes sat on disk
// forever. The sweep must reclaim stale finalized staging AND its sidecar,
// while a fresh one (in-flight or recently finished) survives, and —
// critically — a bucket literally named "tmp" must never have its real
// objects swept by age.
//
// Discovery background: 2026-08 review — RemoveStaleTemps matched only the
// ".tmp" suffix, missing finalized "tmp/<hex>" leftovers entirely; the first
// fix attempt accepted only 64-hex names, but the tier's staging nonce is 32
// hex chars, so the real leftover shape still survived the sweep.
func TestRemoveStaleTempsFinalizedStaging(t *testing.T) {
	s, err := New("local", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	root := s.root
	nonce := strings.Repeat("a", 32) // tier.newTmpKey: 16 random bytes -> 32 hex
	mk := func(p string) {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("staging"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	staleObj := root + "/tmp/" + nonce
	staleSidecar := root + "/tmp/" + nonce + store.MetaSuffix
	freshObj := root + "/tmp/" + strings.Repeat("b", 32)
	mk(staleObj)
	mk(staleSidecar)
	mk(freshObj)
	old := time.Now().Add(-48 * time.Hour)
	for _, p := range []string{staleObj, staleSidecar} {
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	// A user bucket named "tmp" with a real object: validBucket("tmp") is
	// legal, and its objects must never match the staging shape.
	if _, err := s.Put(ctx, "tmp/real-object", strings.NewReader("data"), 4, "", store.PutOptions{}); err != nil {
		t.Fatal(err)
	}

	if err := s.RemoveStaleTemps(24 * time.Hour); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{staleObj, staleSidecar} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("stale finalized staging survived: %v", err)
		}
	}
	if _, err := os.Stat(freshObj); err != nil {
		t.Fatalf("fresh staging was deleted: %v", err)
	}
	if _, err := s.Head(ctx, "tmp/real-object"); err != nil {
		t.Fatalf("bucket \"tmp\" object damaged: %v", err)
	}
}

func TestV6LockRemoveStaleTempsWithExtension(t *testing.T) {
	dir := t.TempDir()
	st, err := New("local", dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	tmpDir := filepath.Join(dir, "tmp")
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	// Staging file with content-type extension leftover must be swept by RemoveStaleTemps
	// 真实形态是 "<64hex>.<ext>.tmp"：stripTempNonce 先去掉 .tmp，
	// stripKnownExtAndMeta 再去掉 .png，最后露出 64 位 content id。
	// 旧用例里的 ".tmp-1234" 既不是 os.CreateTemp 也不是本池的 staging 约定，
	// 从来就不可能被扫掉。
	stale := filepath.Join(tmpDir, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.png.tmp")
	if err := os.WriteFile(stale, []byte("leftover"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	old := time.Now().Add(-48 * time.Hour)
	_ = os.Chtimes(stale, old, old)
	if err := st.RemoveStaleTemps(24 * time.Hour); err != nil {
		t.Fatalf("RemoveStaleTemps: %v", err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("expected extension-bearing staging leftover %s to be removed", stale)
	}
}
