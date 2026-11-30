package s3store

// Tests the remote S3 plugin against a small in-memory S3-compatible HTTP
// server defined below. This doubles as the contract that real backends
// (MinIO/R2) must satisfy for the proxy to work.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"s3proxy/internal/store"
)

const (
	testAK = "ak-test"
	testSK = "sk-test"
)

// memS3 is a minimal S3 server speaking exactly the subset the plugin uses
// (path-style Put/Get/Head/Delete/ListObjectsV2/CreateBucket/HeadBucket).
type memS3 struct {
	mu   sync.Mutex
	data map[string][]byte
	// mod tracks per-key LastModified (set at Put) so the staging sweep
	// can be tested against age; the List response echoes it like real S3.
	mod  map[string]time.Time
	ubs  map[string]bool
	reqs []string // request log for assertions
	// lastCreateBody captures the CreateBucket request body (the
	// LocationConstraint payload) for assertions.
	lastCreateBody string
}

func (m *memS3) handler(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	m.reqs = append(m.reqs, r.Method+" "+r.URL.String())
	m.mu.Unlock()

	clean := strings.TrimPrefix(r.URL.Path, "/")
	b, rest, _ := strings.Cut(clean, "/")
	switch r.Method {
	case http.MethodPut:
		body, _ := io.ReadAll(r.Body)
		if rest == "" {
			m.mu.Lock()
			m.ubs[b] = true
			m.lastCreateBody = string(body)
			m.mu.Unlock()
			w.WriteHeader(http.StatusOK)
			return
		}
		m.data[b+"/"+rest] = body
		m.mod[b+"/"+rest] = time.Now()
		w.Header().Set("ETag", `"`+fmt.Sprintf("%x", body)+`"`)
		w.WriteHeader(http.StatusOK)
	case http.MethodGet:
		if rest == "" {
			if !m.ubs[b] {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			prefix := r.URL.Query().Get("prefix")
			start := r.URL.Query().Get("continuation-token")
			var keys []string
			// Prefix matches run against the object key without the bucket
			// component, mirroring real S3.
			for k := range m.data {
				objKey := strings.TrimPrefix(k, b+"/")
				if strings.HasPrefix(objKey, prefix) && (start == "" || objKey > start) {
					keys = append(keys, objKey)
				}
			}
			sort.Strings(keys)
			var sb strings.Builder
			sb.WriteString(`<?xml version="1.0"?><ListBucketResult>`)
			for _, objKey := range keys {
				// Recompute the full key for the size lookup; the
				// response echoes the bare object key like real S3.
				mod := m.mod[b+"/"+objKey]
				if mod.IsZero() {
					mod = time.Now().UTC()
				}
				sb.WriteString(fmt.Sprintf("<Contents><Key>%s</Key><Size>%d</Size><LastModified>%s</LastModified></Contents>", objKey, len(m.data[b+"/"+objKey]), mod.Format(time.RFC3339)))
			}
			sb.WriteString("<IsTruncated>false</IsTruncated></ListBucketResult>")
			io.WriteString(w, sb.String())
			return
		}
		body, ok := m.data[b+"/"+rest]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		// Minimal bytes=start-end / bytes=start- range handling: real S3
		// answers 206 + Content-Range, which the plugin relies on for the
		// served span.
		if rng := r.Header.Get("Range"); rng != "" {
			var start, end int
			fmt.Sscanf(strings.TrimPrefix(rng, "bytes="), "%d-%d", &start, &end)
			if end == 0 {
				end = len(body) - 1
			}
			if start < 0 || start >= len(body) {
				w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", len(body)))
				w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
				return
			}
			if end >= len(body) {
				end = len(body) - 1
			}
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(body)))
			w.Header().Set("Content-Length", fmt.Sprint(end-start+1))
			w.WriteHeader(http.StatusPartialContent)
			w.Write(body[start : end+1])
			return
		}
		w.Write(body)
	case http.MethodHead:
		if rest == "" {
			if m.ubs[b] {
				w.WriteHeader(http.StatusOK)
			} else {
				w.WriteHeader(http.StatusNotFound)
			}
			return
		}
		if _, ok := m.data[b+"/"+rest]; !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		// Real S3 always returns Content-Length on HEAD; the plugin takes
		// the object size from it.
		w.Header().Set("Content-Length", fmt.Sprint(len(m.data[b+"/"+rest])))
		w.WriteHeader(http.StatusOK)
	case http.MethodDelete:
		delete(m.data, b+"/"+rest)
		w.WriteHeader(http.StatusNoContent)
	}
}

func newTestStore(t *testing.T, cfg Config) (*Store, *memS3, *httptest.Server) {
	t.Helper()
	backend := &memS3{data: map[string][]byte{}, mod: map[string]time.Time{}, ubs: map[string]bool{}}
	ts := httptest.NewServer(http.HandlerFunc(backend.handler))
	t.Cleanup(ts.Close)
	cfg.Endpoint = ts.URL
	cfg.AK = testAK
	cfg.SK = testSK
	st, err := New("s3-test", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st, backend, ts
}

func TestS3PutGetHeadDelete(t *testing.T) {
	// Discovery background: first integration of the plugin with a
	// remote; the ResponseContentRange parse (bytes a-b/c) turned out to
	// be the subtle part of ranged GETs.
	st, _, _ := newTestStore(t, Config{Region: "us-east-1", Bucket: "archive"})

	ctx := context.Background()
	if err := st.EnsureBucket(ctx, "mybkt"); err != nil {
		t.Fatal(err)
	}
	info, err := st.Put(ctx, "mybkt/a/b.txt", strings.NewReader("hello world"), 11, "text/plain", store.PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if info.ETag == "" {
		t.Fatal("missing ETag from remote")
	}

	got, err := st.Get(ctx, "mybkt/a/b.txt", store.Range{Start: 6, End: -1})
	if err != nil {
		t.Fatal(err)
	}
	defer got.Body.Close()
	body, _ := io.ReadAll(got.Body)
	if string(body) != "world" {
		t.Fatalf("ranged get: %q", body)
	}
	if got.Span.Start != 6 || got.Span.End != 10 {
		t.Fatalf("span: %+v", got.Span)
	}

	head, err := st.Head(ctx, "mybkt/a/b.txt")
	if err != nil {
		t.Fatal(err)
	}
	if head.Size != 11 {
		t.Fatalf("head size %d", head.Size)
	}

	if err := st.Delete(ctx, "mybkt/a/b.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Head(ctx, "mybkt/a/b.txt"); err != store.ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestS3PrefixModeLists(t *testing.T) {
	// Prefix mode: every frontend bucket lives under one remote bucket.
	st, backend, _ := newTestStore(t, Config{Region: "us-east-1", Bucket: "archive"})
	ctx := context.Background()
	st.EnsureBucket(ctx, "bktA")
	st.EnsureBucket(ctx, "bktB")
	if _, err := st.Put(ctx, "bktA/one.txt", strings.NewReader("1"), 1, "", store.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put(ctx, "bktA/two.txt", strings.NewReader("22"), 2, "", store.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put(ctx, "bktB/three.txt", strings.NewReader("333"), 3, "", store.PutOptions{}); err != nil {
		t.Fatal(err)
	}

	pg, err := st.List(ctx, "bktA/", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(pg.Entries) != 2 {
		t.Fatalf("expected 2 entries, got %d (%v)", len(pg.Entries), pg.Entries)
	}
	// The remote must have stored everything under the single archive
	// bucket (flat keys), proving prefix-mode mapping.
	backend.mu.Lock()
	defer backend.mu.Unlock()
	for k := range backend.data {
		if !strings.HasPrefix(k, "archive/") {
			t.Fatalf("key %q escaped prefix-mode bucket", k)
		}
	}
}

func TestS3EnsureBucketLocationConstraint(t *testing.T) {
	// EnsureBucket must send LocationConstraint only for regions that
	// require it (anything but "" / "auto"): R2 answers
	// InvalidLocationConstraint to an unrecognized constraint, so a
	// region="auto" cold pool could never create its bucket — the tier
	// would then silently treat it as an empty pool on every Rebuild.
	// Discovery background: 2026-08 review — the constraint was sent
	// unconditionally with cfg.Region.
	for _, tc := range []struct {
		region   string
		wantBody bool // whether the CreateBucket body carries LocationConstraint
	}{
		// AWS S3 forbids a LocationConstraint for us-east-1 (the default
		// region) and R2 rejects the "auto" constraint; both must be omitted.
		{"us-east-1", false},
		{"auto", false},
	} {
		st, backend, _ := newTestStore(t, Config{Region: tc.region, Bucket: "archive"})
		if err := st.EnsureBucket(context.Background(), "mybkt"); err != nil {
			t.Fatalf("region %q: %v", tc.region, err)
		}
		backend.mu.Lock()
		body := backend.lastCreateBody
		backend.mu.Unlock()
		if got := strings.Contains(body, "LocationConstraint"); got != tc.wantBody {
			t.Fatalf("region %q: LocationConstraint in body = %v, want %v (body %q)", tc.region, got, tc.wantBody, body)
		}
	}
}

// TestS3RemoveStaleTemps — the tier streams content-hash writes to
// "tmp/<nonce>" (nonce = 32 hex chars) and only renames the key out to the
// content id (or deletes it on a dedup hit) once the sha256 is known; an
// interruption between those steps leaves the key on the remote forever.
// The local pool has swept its disk since the first review round, but the
// interface assertion in tier.Run matched only local.Store — an S3 hot
// pool (R2/MinIO) leaked every interrupted upload's staging key, with no
// automatic cleanup. The sweep must delete only STALE staging shapes under
// "tmp/", keep fresh ones, and never touch a real user bucket named "tmp"
// (prefix mode maps it to the same "tmp/" prefix).
//
// Discovery background: 2026-08 review — the S3 leak was documented as a
// known limitation ("热池为 S3 时 tmp/ 暂存残片同样无自动清理") and closed
// by adding the s3store sweep sharing the store.IsTierTmpName shape gate.
func TestS3RemoveStaleTemps(t *testing.T) {
	st, backend, _ := newTestStore(t, Config{Region: "auto", Bucket: "archive"})
	ctx := context.Background()
	if err := st.EnsureBucket(ctx, "data"); err != nil {
		t.Fatal(err)
	}
	nonce := strings.Repeat("a", 32)
	stale := store.TmpPrefix + nonce
	fresh := store.TmpPrefix + strings.Repeat("b", 32)
	if _, err := st.Put(ctx, stale, strings.NewReader("staging"), 7, "", store.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put(ctx, fresh, strings.NewReader("staging2"), 8, "", store.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	// A user object in a bucket literally named "tmp" (key "tmp/real-object")
	// must survive the sweep even when old.
	if _, err := st.Put(ctx, "tmp/real-object", strings.NewReader("user data"), 9, "", store.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	backend.mod["archive/"+stale] = time.Now().Add(-48 * time.Hour)
	backend.mod["archive/tmp/real-object"] = time.Now().Add(-48 * time.Hour)
	backend.mu.Unlock()

	if err := st.RemoveStaleTemps(24 * time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Head(ctx, stale); err != store.ErrNotFound {
		t.Fatalf("stale staging survived: %v", err)
	}
	if _, err := st.Head(ctx, fresh); err != nil {
		t.Fatalf("fresh staging deleted: %v", err)
	}
	if _, err := st.Head(ctx, "tmp/real-object"); err != nil {
		t.Fatalf("user object in bucket \"tmp\" swept: %v", err)
	}
}

func TestS3PerBucketMode(t *testing.T) {
	// Per-bucket mode: the remote bucket name equals the frontend bucket.
	// The tier always EnsuresBucket before use (matching the api
	// CreateBucket flow), so this test mirrors that.
	st, _, _ := newTestStore(t, Config{Region: "us-east-1"})
	ctx := context.Background()
	if err := st.EnsureBucket(ctx, "mybkt"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put(ctx, "mybkt/one.txt", strings.NewReader("x"), 1, "", store.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Head(ctx, "mybkt/one.txt"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := st.BucketExists(ctx, "mybkt"); !ok {
		t.Fatal("bucket should exist")
	}
}

func TestS3NotFoundMaps(t *testing.T) {
	// Discovery background: without mapping remote 404 codes/NoSuchKey to
	// store.ErrNotFound, the tier's read-through probing treated misses as
	// backend failures and errored instead of healing.
	st, _, _ := newTestStore(t, Config{Region: "us-east-1", Bucket: "archive"})
	ctx := context.Background()
	if _, err := st.Head(ctx, "nope/nothing"); err != store.ErrNotFound {
		t.Fatalf("head: got %v", err)
	}
	if _, err := st.Get(ctx, "nope/nothing", store.Range{}); err != store.ErrNotFound {
		t.Fatalf("get: got %v", err)
	}
	// Delete of a missing key must not error either (tier sweeps every
	// pool unconditionally).
	if err := st.Delete(ctx, "nope/nothing"); err != nil {
		t.Fatalf("delete: %v", err)
	}
}

var _ = time.Now

// TestReviewZeroByteObjectGet — a full read of a 0-byte object must not
// send any Range header, so the backend answers 200 with an empty body.
//
// Discovery background: 2026-08 review — Get() translated a full-object
// read into "bytes=0-"; real S3 (and AWS/MinIO/R2 alike) rejects a range
// whose start is past EOF: 416 RequestedRangeNotSatisfiable. Every 0-byte
// object became unreadable (missing after GET, missing during sweep
// comparisons). Fix: only set Range when Start > 0 or End >= 0, i.e. the
// caller actually narrowed the span.
func TestReviewZeroByteObjectGet(t *testing.T) {
	st, _, _ := newTestStore(t, Config{Region: "us-east-1", Bucket: "archive"})
	ctx := context.Background()
	if err := st.EnsureBucket(ctx, "mybkt"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put(ctx, "mybkt/empty", strings.NewReader(""), 0, "text/plain", store.PutOptions{}); err != nil {
		t.Fatal(err)
	}

	got, err := st.Get(ctx, "mybkt/empty", store.Range{Start: 0, End: -1})
	if err != nil {
		t.Fatalf("read of 0-byte object: %v", err)
	}
	defer got.Body.Close()
	body, _ := io.ReadAll(got.Body)
	if len(body) != 0 {
		t.Fatalf("expected empty body, got %q", body)
	}

	head, err := st.Head(ctx, "mybkt/empty")
	if err != nil {
		t.Fatal(err)
	}
	if head.Size != 0 {
		t.Fatalf("head size %d", head.Size)
	}
}
