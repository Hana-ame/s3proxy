// Package local implements the Store interface on a plain filesystem
// directory. It is the "hot buffer" pool in the default deployment: cheap,
// instant access, and the tiering engine later streams idle objects out of
// it into remote S3 pools.
//
// Layout inside the data dir:
//
//	<root>/<bucket>/<key...>          object bytes
//	<root>/<bucket>/<key>.meta.json   sidecar: ContentType/ETag/Modified
//	<root>/<bucket>/<key>.tmp         in-flight writes (cleaned by WriteTemp)
//
// The sidecar exists so the plugin remains self-describing for index rebuilds
// (see tier); it does not store tier information.
package local

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"s3proxy/internal/store"
)

// Staging suffixes / namespace are shared with the s3store sweep; see
// store.TmpPrefix / store.IsTierTmpName. Finalized-but-unconsumed entries
// under "tmp/" are reclaimed by RemoveStaleTemps.
//
// NOTE: the shared staging convention makes the bucket name "tmp"
// effectively RESERVED on local pools — a real user bucket "tmp" whose
// object happens to be named like staging (see store.IsTierTmpName) can be
// swept by age. The tier convention chooses this tradeoff; documented in
// README "已知限制".
type Store struct {
	name string
	root string
}

// New returns a Store named name persisting under root.
func New(name, root string) (*Store, error) {
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, fmt.Errorf("local: create %s: %w", root, err)
	}
	return &Store{name: name, root: root}, nil
}

func (s *Store) Name() string { return s.name }

func (s *Store) Close() error { return nil }

func (s *Store) objectPath(key string) string {
	return filepath.Join(s.root, filepath.FromSlash(key))
}

// extSuffix returns the extension for a content id key, empty for staging keys.
func extSuffix(key, contentType string) string {
	if !store.IsContentID(key) {
		return ""
	}
	return store.ExtForContentType(contentType)
}

// resolvePath finds the on-disk path for a content id, trying both bare id
// and id.<ext> forms for backwards compat (pre-ext objects are bare).
func (s *Store) resolvePath(key string) (string, error) {
	base := s.objectPath(key)
	if _, err := os.Stat(base); err == nil {
		return base, nil
	}
	matches, _ := filepath.Glob(base + ".*")
	if len(matches) > 0 {
		sort.Strings(matches)
		return matches[0], nil
	}
	return base, nil // not found; caller will get ErrNotFound on open
}

// validKey rejects segments that could escape the data root (path traversal)
// or confuse the sidecar layout. Discovery background: the old s3-store
// upstream had no such guard and let "PUT /bucket/../etc/x" write outside
// the data dir; the guard was added after a code review of that file.
func validKey(key string) bool {
	if key == "" {
		return false
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, "\\\x00") {
			return false
		}
	}
	return true
}

type sidecar struct {
	ContentType string    `json:"content_type"`
	ETag        string    `json:"etag"`
	Modified    time.Time `json:"modified"`
}

func (s *Store) loadSidecar(objPath string) (sidecar, error) {
	var m sidecar
	data, err := os.ReadFile(objPath + store.MetaSuffix)
	if err != nil {
		// A missing sidecar is tolerated on rebuild: the file itself is
		// the source of truth for size, and zero metadata is fine for a
		// reconstructed index. But Head/Get on a live object SHOULD have
		// one, so this also covers objects written by other tools.
		if os.IsNotExist(err) {
			return m, nil
		}
		return m, err
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return m, err
	}
	return m, nil
}

func (s *Store) saveSidecar(objPath string, m sidecar) error {
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	// Write to a temp file then rename so readers never observe a torn
	// sidecar (same pattern as the object bytes themselves).
	tmp := objPath + store.MetaSuffix + store.TmpSuffix
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, objPath+store.MetaSuffix)
}

// fileMD5 returns the hex MD5 of a file's bytes; the local plugin's ETag
// convention (S3 uses object md5 for non-multipart writes).
func fileMD5(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := md5.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func stripQuotes(etag string) string { return strings.Trim(etag, `"`) }

func (s *Store) Put(ctx context.Context, key string, r io.Reader, size int64, contentType string, opts store.PutOptions) (store.ObjectInfo, error) {
	if !validKey(key) {
		return store.ObjectInfo{}, fmt.Errorf("local: invalid key %q", key)
	}
	ext := extSuffix(key, contentType)
	objPath := s.objectPath(key) + ext
	if err := os.MkdirAll(filepath.Dir(objPath), 0o755); err != nil {
		return store.ObjectInfo{}, err
	}
	// Write to <key>.tmp then rename: an interrupted PUT never leaves a
	// half-written object visible under its final name, and concurrent
	// readers keep seeing either the old or the new object, never a mix.
	tmp := objPath + store.TmpSuffix
	f, err := os.Create(tmp)
	if err != nil {
		return store.ObjectInfo{}, err
	}
	if size > 0 {
		if _, err := io.CopyN(f, r, size); err != nil {
			f.Close()
			os.Remove(tmp)
			return store.ObjectInfo{}, err
		}
	} else {
		// size<0 means "read to EOF" (chunked Transfer-Encoding upload);
		// the real size is taken from the file after the copy.
		if _, err := io.Copy(f, r); err != nil {
			f.Close()
			os.Remove(tmp)
			return store.ObjectInfo{}, err
		}
		st, err := f.Stat()
		if err != nil {
			f.Close()
			os.Remove(tmp)
			return store.ObjectInfo{}, err
		}
		size = st.Size()
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return store.ObjectInfo{}, err
	}
	if err := os.Rename(tmp, objPath); err != nil {
		os.Remove(tmp)
		return store.ObjectInfo{}, err
	}

	var etag string
	if opts.ETag != "" {
		// Caller (multipart complete) supplies the composite ETag S3
		// clients validate; the on-disk bytes are the concatenation of
		// parts so their local MD5 would not equal it anyway.
		etag = opts.ETag
	} else {
		sum, err := fileMD5(objPath)
		if err != nil {
			return store.ObjectInfo{}, err
		}
		etag = `"` + sum + `"`
	}
	now := time.Now()
	sc := sidecar{ContentType: contentType, ETag: etag, Modified: now}
	if err := s.saveSidecar(objPath, sc); err != nil {
		return store.ObjectInfo{}, err
	}
	return store.ObjectInfo{
		Key:          key,
		Size:         size,
		ETag:         etag,
		ContentType:  contentType,
		LastModified: now,
		StorageClass: "STANDARD",
	}, nil
}

func (s *Store) Get(ctx context.Context, key string, rng store.Range) (store.GetResult, error) {
	if !validKey(key) {
		return store.GetResult{}, store.ErrNotFound
	}
	objPath, err := s.resolvePath(key)
	if err != nil {
		return store.GetResult{}, err
	}
	sc, err := s.loadSidecar(objPath)
	if err != nil {
		return store.GetResult{}, err
	}
	f, err := os.Open(objPath)
	if err != nil {
		if os.IsNotExist(err) {
			return store.GetResult{}, store.ErrNotFound
		}
		return store.GetResult{}, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return store.GetResult{}, err
	}
	// A 0-byte object must still serve a full read: {0,-1} resolves to
	// end=-1 here, and the start>end guard below would otherwise reject
	// the empty body as an invalid range (500 on every GET of an empty
	// object). Discovery background: found during the 2026-08 review —
	// MemStore handled this, local did not.
	// Bytes are only served when the file is non-empty: a real range
	// request (start>=0) can never reach this point for size 0 — the API
	// layer refuses ranges with start >= object size — so the only
	// reachable case is the full read, which must yield an empty body.
	if st.Size() == 0 {
		body := &rangeReader{f: f, section: io.NewSectionReader(f, 0, 0)}
		return store.GetResult{
			Body: body,
			Info: store.ObjectInfo{
				Key:          key,
				Size:         0,
				ETag:         sc.ETag,
				ContentType:  sc.ContentType,
				LastModified: sc.Modified,
				StorageClass: "STANDARD",
			},
			Span: store.Range{Start: 0, End: -1},
		}, nil
	}
	start, end := rng.Start, rng.End
	if end < 0 || end >= st.Size() {
		end = st.Size() - 1
	}
	if start < 0 || start > end {
		f.Close()
		return store.GetResult{}, fmt.Errorf("local: range %d-%d invalid for size %d", rng.Start, rng.End, st.Size())
	}
	body := &rangeReader{f: f, section: io.NewSectionReader(f, start, end-start+1)}
	return store.GetResult{
		Body: body,
		Info: store.ObjectInfo{
			Key:          key,
			Size:         st.Size(),
			ETag:         sc.ETag,
			ContentType:  sc.ContentType,
			LastModified: sc.Modified,
			StorageClass: "STANDARD",
		},
		Span: store.Range{Start: start, End: end},
	}, nil
}

// rangeReader streams a byte span and closes the underlying file. The file
// descriptor is the read cursor: SectionReader offsets are relative to its
// start, and io.NewSectionReader positions it once at construction.
type rangeReader struct {
	f       *os.File
	section *io.SectionReader
}

func (rr *rangeReader) Read(p []byte) (int, error) { return rr.section.Read(p) }
func (rr *rangeReader) Close() error               { return rr.f.Close() }

func (s *Store) Head(ctx context.Context, key string) (store.ObjectInfo, error) {
	if !validKey(key) {
		return store.ObjectInfo{}, store.ErrNotFound
	}
	objPath, err := s.resolvePath(key)
	if err != nil {
		return store.ObjectInfo{}, err
	}
	sc, err := s.loadSidecar(objPath)
	if err != nil {
		return store.ObjectInfo{}, err
	}
	st, err := os.Stat(objPath)
	if err != nil {
		if os.IsNotExist(err) {
			return store.ObjectInfo{}, store.ErrNotFound
		}
		return store.ObjectInfo{}, err
	}
	return store.ObjectInfo{
		Key:          key,
		Size:         st.Size(),
		ETag:         sc.ETag,
		ContentType:  sc.ContentType,
		LastModified: sc.Modified,
		StorageClass: "STANDARD",
	}, nil
}

func (s *Store) Delete(ctx context.Context, key string) error {
	if !validKey(key) {
		return nil
	}
	// Remove both bare and ext forms for backwards compat.
	for _, p := range []string{s.objectPath(key), func() string { q, _ := s.resolvePath(key); return q }()} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
		os.Remove(p + store.MetaSuffix)
		os.Remove(p + store.TmpSuffix)
		// Also clean any other ext variants that might exist.
		for _, m := range func() []string { ms, _ := filepath.Glob(s.objectPath(key) + ".*"); return ms }() {
			os.Remove(m)
			os.Remove(m + store.MetaSuffix)
		}
	}
	return nil
}

func (s *Store) List(ctx context.Context, keyPrefix string, startAfter string, maxKeys int) (store.ListOutput, error) {
	if maxKeys <= 0 {
		maxKeys = 1000
	}
	var out store.ListOutput
	keys := make([]string, 0, 64)
	// Walk the whole data root and filter: a prefix like "bkt2/x" is not
	// necessarily a real directory, so it cannot be the walk root. Full
	// scans are fine at this pool's scale; the tier index serves the
	// frontend paging anyway.
	err := filepath.WalkDir(s.root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return filepath.SkipDir
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(s.root, path)
		if err != nil {
			return nil
		}
		key := filepath.ToSlash(rel)
		if strings.HasSuffix(key, store.MetaSuffix) || strings.HasSuffix(key, store.TmpSuffix) {
			return nil
		}
		// Physical files may carry an extension (id.<ext>) for ls
		// readability; strip it for the tier's logical key (bare id).
		if bare := strings.TrimSuffix(key, filepath.Ext(key)); bare != key && store.IsContentID(bare) {
			key = bare
		}
		if !strings.HasPrefix(key, keyPrefix) {
			return nil
		}
		if startAfter != "" && key <= startAfter {
			return nil
		}
		keys = append(keys, key)
		return nil
	})
	if err != nil {
		return out, err
	}
	sort.Strings(keys)
	for _, k := range keys {
		if len(out.Entries) >= maxKeys {
			out.IsTruncated = true
			break
		}
		info, err := s.Head(ctx, k)
		if err != nil {
			info = store.ObjectInfo{Key: k}
		}
		out.Entries = append(out.Entries, info)
	}
	if out.IsTruncated {
		out.NextToken = out.Entries[len(out.Entries)-1].Key
	}
	return out, nil
}

func (s *Store) EnsureBucket(ctx context.Context, bucket string) error {
	if !validKey(bucket) {
		return fmt.Errorf("local: invalid bucket name %q", bucket)
	}
	return os.MkdirAll(filepath.Join(s.root, bucket), 0o755)
}

func (s *Store) BucketExists(ctx context.Context, bucket string) (bool, error) {
	st, err := os.Stat(filepath.Join(s.root, bucket))
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return st.IsDir(), nil
}

func (s *Store) Buckets(ctx context.Context) ([]string, error) {
	entries, err := os.ReadDir(s.root)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() && validKey(e.Name()) {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

// RemoveStaleTemps deletes leftover write staging files older than age.
// Only tier-created staging shapes are matched (see store.IsTierTmpName):
//   - "tmp/<hex>" — the tier streams content-hash writes here (nonce = 32
//     hex chars, tier.newTmpKey; the local pool stages the bytes as
//     "tmp/<nonce>.tmp" while writing), then either renames that into the
//     content id (new content), deletes it (dedup hit / bad digest) — or
//     crashes / fails between the two. A "tmp/<nonce>" left behind has no
//     ".tmp" suffix, so the old suffix-only sweep missed it forever
//     (2026-08 review). The .tmp/.meta.json staging suffixes are optional.
//   - "<64hex>.tmp" at the pool ROOT — an interrupted promote transfer
//     writing to the hot pool (content ids live at the root, see
//     tier.transfer; the local pool has no "data/" prefix). The root branch
//     additionally requires the ".tmp" suffix: a finalized "<id>" at the
//     root is a LIVE resource, and its file mtime is the migration time, so
//     an old object would look "stale" and get swept (data loss).
//
// User objects always live under "bucket/key" (a slash), so an object whose
// key merely ends in ".tmp" — e.g. "photos/raw.tmp" in any bucket — is
// never matched. This is deliberately STRICTER than the old store-wide
// ".tmp" suffix sweep, which deleted such objects after 24h of no writes
// (the S3 backend never had that hazard). The cost: an interrupted direct
// pool Put (standalone s3-store HTTP API, which never runs a sweep anyway)
// leaves "<key>.tmp" behind forever — same class as the finalized orphans
// the README documents as Rebuild-reclaimed.
//
// "tmp" is a legal bucket name: a user bucket "tmp" whose object happens to
// be named like staging can still be swept by age (documented tier
// convention, see store.TmpPrefix). The shape gate is shared with the
// s3store sweep so both backends reclaim the same leftovers.
func (s *Store) RemoveStaleTemps(age time.Duration) error {
	cutoff := time.Now().Add(-age)
	return filepath.WalkDir(s.root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(s.root, path)
		if err != nil {
			return nil
		}
		// filepath.Rel is OS-separated ("\" on Windows); normalize to the
		// forward-slash staging convention before the prefix match, or
		// the sweep silently never fires on Windows builds.
		rel = filepath.ToSlash(rel)
		var isStaging bool
		switch {
		case strings.HasPrefix(rel, store.TmpPrefix):
			isStaging = store.IsTierTmpName(strings.TrimPrefix(rel, store.TmpPrefix))
		case !strings.Contains(rel, "/") && strings.HasSuffix(rel, store.TmpSuffix):
			isStaging = store.IsTierTmpName(strings.TrimSuffix(rel, store.TmpSuffix))
		}
		if !isStaging {
			return nil
		}
		info, err := d.Info()
		if err == nil && info.ModTime().Before(cutoff) {
			os.Remove(path)
		}
		return nil
	})
}

// Rename moves an object to another key within the same root. The tier
// layer uses this to finalize content-addressed writes: bytes were streamed
// to a temporary key while hashing, and once the sha256 is known the
// temporary file is renamed into place without copying. Overwriting an
// existing target (same id written twice concurrently) is safe: the content
// is identical by construction.
//
// When the destination is a content id, the physical file gains an extension
// derived from the staged sidecar's ContentType for `ls` readability.
func (s *Store) Rename(ctx context.Context, fromKey, toKey string) error {
	if !validKey(fromKey) || !validKey(toKey) {
		return fmt.Errorf("local: rename %q -> %q: invalid key", fromKey, toKey)
	}
	from := s.objectPath(fromKey)
	toBase := s.objectPath(toKey)
	ext := ""
	if sc, err := s.loadSidecar(from); err == nil && store.IsContentID(toKey) {
		ext = store.ExtForContentType(sc.ContentType)
	}
	to := toBase + ext
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	if err := os.Rename(from, to); err != nil {
		return err
	}
	// Move the sidecar along. If it is missing (tmp write did not finish
	// sidecar yet) ignore; the target keeps whatever metadata it had.
	if _, err := os.Stat(from + store.MetaSuffix); err == nil {
		os.Rename(from+store.MetaSuffix, to+store.MetaSuffix)
	} else {
		os.Remove(to + store.MetaSuffix)
	}
	return nil
}

var _ store.Store = (*Store)(nil)
var _ store.Renamer = (*Store)(nil)
