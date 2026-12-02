package tier

import (
	"context"
	"s3proxy/internal/store"
	"sort"
	"strings"
)

// ListParams mirrors the S3 ListObjects query parameters, minus
// continuation/marker distinction which the api layer normalizes.
type ListParams struct {
	Bucket     string
	Prefix     string
	Delimiter  string
	StartAfter string // absolute "bucket/key" resume position
	MaxKeys    int
}

// ListResult is one page of a listing.
type ListResult struct {
	Entries        []store.ObjectInfo // Contents
	CommonPrefixes []string
	IsTruncated    bool
	NextToken      string // deepest key scanned; absolute "bucket/key"
}

// ListObjects pages the name layer (the merged view across tiers — pools
// cannot group, and names only exist here).
func (t *TieredStore) ListObjects(ctx context.Context, p ListParams) (ListResult, error) {
	// max-keys=0 is a legal AWS page size (an empty page that stays
	// truncated when more keys match); only negative values fall back to
	// the 1000 default, and oversized pages are clamped — AWS rejects
	// >1000, lenient clamping keeps naive clients working.
	// Discovery background: 2026-08 review — <=0 collapsed to 1000, so
	// `?max-keys=0` probes (some tooling checks emptiness this way)
	// silently returned up to a thousand keys.
	if p.MaxKeys < 0 {
		p.MaxKeys = 1000
	}
	if p.MaxKeys > 1000 {
		p.MaxKeys = 1000
	}
	base := p.Bucket + "/"
	keyPrefix := base + p.Prefix
	var out ListResult

	t.mu.RLock()
	keys := make([]string, 0, len(t.idx))
	for fk := range t.idx {
		if strings.HasPrefix(fk, keyPrefix) {
			keys = append(keys, fk)
		}
	}
	sort.Strings(keys)
	t.mu.RUnlock()

	emitted := 0
	lastEmitted := "" // deepest key consumed so far (monotonic)
	lastCP := ""      // previous grouped common prefix, dedupe consecutive
	truncated := false
	for _, fk := range keys {
		if p.StartAfter != "" && fk <= p.StartAfter {
			continue
		}
		// Prefix-stripped remainder; the emitted key keeps the prefix, the
		// common prefix is computed against the remainder after it.
		// Discovery background: grouping used to index the delimiter
		// inside the prefix itself, producing "dir/dir/"-style prefixes
		// and empty listings for subdirectories.
		rest := strings.TrimPrefix(fk, keyPrefix)
		cp := ""
		// AWS groups everything after the first delimiter inside the
		// prefix remainder into a CommonPrefix; a key exactly equal to its
		// own common prefix stays a real object.
		if p.Delimiter != "" {
			if i := strings.Index(rest, p.Delimiter); i >= 0 {
				cp = p.Prefix + rest[:i+len(p.Delimiter)]
			}
		}
		if cp != "" {
			if cp == p.Prefix+rest {
				cp = "" // the object itself is the delimiter name; list it
			} else if cp == lastCP {
				// Already grouped by a previous key; consume it without
				// emitting so the page token still advances past it.
				lastEmitted = fk
				continue
			}
		}
		// Truncation check BEFORE consuming this key: a page boundary must
		// not advance the token past a key that was never emitted.
		if emitted >= p.MaxKeys {
			truncated = true
			if p.MaxKeys == 0 {
				// Empty page: AWS still reports IsTruncated when more keys
				// match, and the next token must advance past the current
				// position, or a continuation request would loop on empty
				// pages forever (token stays "" forever).
				lastEmitted = fk
			}
			break
		}
		lastEmitted = fk
		if cp != "" {
			lastCP = cp
			out.CommonPrefixes = append(out.CommonPrefixes, cp)
			emitted++
			continue
		}
		e, err := t.getEntry(fk)
		if err != nil {
			continue
		}
		out.Entries = append(out.Entries, store.ObjectInfo{
			Key:          strings.TrimPrefix(fk, base),
			Size:         e.Size,
			ETag:         e.ETag,
			ContentType:  e.ContentType,
			LastModified: e.LastModified,
			StorageClass: e.StorageClass,
		})
		emitted++
	}
	out.IsTruncated = truncated
	out.NextToken = lastEmitted
	return out, nil
}

// ListBuckets returns every bucket the frontend created, oldest first.
func (t *TieredStore) ListBuckets(ctx context.Context) ([]store.BucketInfo, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]store.BucketInfo, 0, len(t.buckets))
	for name, created := range t.buckets {
		out = append(out, store.BucketInfo{Name: name, Created: created})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// CreateBucket records the bucket and ensures the pools can accept writes
// (idempotent on the backends).
func (t *TieredStore) CreateBucket(ctx context.Context, bucket string) error {
	t.mu.RLock()
	_, exists := t.buckets[bucket]
	t.mu.RUnlock()
	if exists {
		return store.ErrBucketExists
	}
	for _, p := range t.allPools() {
		if err := p.EnsureBucket(ctx, "data"); err != nil {
			return err
		}
	}
	t.mu.Lock()
	if _, exists := t.buckets[bucket]; exists {
		t.mu.Unlock()
		return store.ErrBucketExists
	}
	created := t.now()
	if err := t.upBucketLocked(bucket, created); err != nil {
		t.mu.Unlock()
		return err
	}
	t.buckets[bucket] = created
	t.mu.Unlock()
	return nil
}

// HeadBucket reports whether the bucket exists.
func (t *TieredStore) HeadBucket(ctx context.Context, bucket string) error {
	t.mu.RLock()
	_, ok := t.buckets[bucket]
	t.mu.RUnlock()
	if !ok {
		return store.ErrNotFound
	}
	return nil
}

// DeleteBucket removes the bucket; ErrNotEmpty if it still holds objects.
func (t *TieredStore) DeleteBucket(ctx context.Context, bucket string) error {
	t.mu.Lock()
	_, ok := t.buckets[bucket]
	if !ok {
		t.mu.Unlock()
		return store.ErrNotFound
	}
	remaining := 0
	for fk := range t.idx {
		if b, _ := splitKey(fk); b == bucket {
			remaining++
		}
	}
	if remaining > 0 {
		t.mu.Unlock()
		return store.ErrNotEmpty
	}
	if err := t.delBucketLocked(bucket); err != nil {
		t.mu.Unlock()
		return err
	}
	delete(t.buckets, bucket)
	t.mu.Unlock()
	return nil
}
