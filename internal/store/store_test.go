package store

import (
	"context"
	"io"
	"strings"
	"testing"
)

// TestReviewChunkedPutUnknownSize — a Put with size<0 (chunked upload)
// must store the full body.
//
// Discovery background: 2026-08 review of MemStore.Put —
// LimitReader(r, size+1) with size=-1 produces an empty body, so every
// chunked PUT silently stored 0 bytes while the tier trusted the
// advertised size and the pool index reported it (readers got nothing).
// Fix: read to EOF for size<0, mirroring the local pool.
func TestReviewChunkedPutUnknownSize(t *testing.T) {
	m := NewMem("m")
	info, err := m.Put(context.Background(), "bkt/k", strings.NewReader("chunked-body"), -1, "application/octet-stream", PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if info.Size != int64(len("chunked-body")) {
		t.Fatalf("size %d, want %d", info.Size, len("chunked-body"))
	}
	got, err := m.Get(context.Background(), "bkt/k", Range{Start: 0, End: -1})
	if err != nil {
		t.Fatal(err)
	}
	defer got.Body.Close()
	b, err := io.ReadAll(got.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "chunked-body" {
		t.Fatalf("body %q", b)
	}
}

// TestIsTierTmpName — the sweeps' shape gate (local disk sweep AND the
// s3store remote sweep) decides what may be deleted under a bucket
// literally named "tmp", so the accepted shapes must be exactly the tier's
// staging ones: the 32-hex write nonce and the 64-hex content id, each
// optionally suffixed with the .tmp / .meta.json staging suffixes. Anything
// else (shorter names, uppercase hex, non-hex) must not match, or a user
// object in bucket "tmp" could be swept by age.
//
// Discovery background: 2026-08 review — the first fix accepted only 64
// hex, missing the real 32-hex nonce leftover; and the shape gate doubles
// as the protection for user buckets named "tmp", so its boundaries are
// worth pinning down directly.
func TestIsTierTmpName(t *testing.T) {
	nonce32 := strings.Repeat("a", 32)
	hex64 := strings.Repeat("b", 64)
	for _, tc := range []struct {
		name string
		want bool
	}{
		{nonce32, true},                     // finalized staging (the real leftover shape)
		{hex64, true},                       // content id (defensive)
		{nonce32 + TmpSuffix, true},         // in-flight staging
		{nonce32 + MetaSuffix, true},        // finalized sidecar
		{hex64 + MetaSuffix, true},          // content-id sidecar (defensive)
		{nonce32[:31], false},               // wrong length
		{strings.ToUpper(nonce32), false},   // uppercase is not the staging convention
		{strings.Repeat("g", 32), false},    // non-hex
		{"real-object", false},              // ordinary user object in bucket "tmp"
		{"real-object" + MetaSuffix, false}, // its sidecar
	} {
		if got := IsTierTmpName(tc.name); got != tc.want {
			t.Errorf("IsTierTmpName(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}
