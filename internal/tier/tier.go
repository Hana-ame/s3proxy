// Package tier implements the buffer/tiering policy on top of storage
// plugins, with content-addressed deduplication.
//
// Two layers, mirroring the S3 object model:
//
//   - objects (the name layer): "bucket/key" -> content id (sha256 of the
//     bytes) plus per-key metadata (ContentType, x-amz-meta-*, times).
//     Multiple keys can reference the same id; a copy is then a pure
//     mapping insert (zero bytes moved).
//   - resources (the content layer): id -> the pool physically holding the
//     bytes, refcount, size and entity tag. Every id exists at most once
//     across all pools: same content uploaded to different keys shares one
//     resource ("content dedup").
//
// Pools store bytes keyed by the content id (not by bucket/key), so the
// name layer is the ONLY place that knows names. Consequences, documented
// up front:
//
//   - Rebuild() can restore resources from a pool listing, but never the
//     name layer — bucket/key names are not recoverable from content
//     addressing. After a lost index, names are gone for good.
//   - S3 cold pools must run in prefix mode (single remote bucket for all
//     ids); per-bucket mode conflicts with global dedup. main validates.
//   - Overwriting a key releases the old content's refcount immediately;
//     there is no versioning (a previous version is deleted as soon as its
//     last reference disappears).
//
// Tiering policy on top: writes always land in the hot pool; idle
// resources (no access for coldAfter, or the hot pool exceeding
// maxHotBytes) are migrated to a cold pool by the background loop;
// reads from a cold pool can promote the resource back to hot.
// The LastAccess of a resource is the max over its referencing keys, so
// deduplicated content benefits from the accesses of all its aliases.
//
// Persistence: SQLite (WAL, single writer connection) mirrors the in-memory
// maps with one row write per mutation; access times are durable so a
// restart never drains the buffer instantly (a failure of the previous
// JSON-index design, where touch was memory-only).
//
// External control (no HTTP admin endpoint): a second process (see cmd/
// s3-admin) opens the same SQLite file and writes INTO control tables. The
// tier consumes them on two occasions only — at startup, and when the
// sentinel file (statePath + ".ctl") is touched AFTER the write. There is
// NO periodic polling of the control tables (an early design polled the
// DB every second; the sentinel design makes the steady-state cost zero).
//
//   - control(k,v): runtime overrides of auto_enabled / cold_after_ms /
//     max_hot_bytes / promote_on_access — the memory maps are authoritative
//     for object data, so external edits MUST go through these tables or
//     they get silently overwritten by the next upsert.
//   - commands(seq,verb,arg): force operations (migrate / promote by key or
//     content id) executed on ingest.
//
// Read-side queries (status, idle detection) can be done directly with any
// SQLite client against the resources/objects tables — they are a live
// mirror of the in-memory state; v_cold_status provides ready-made idle
// seconds per resource.
package tier

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite, no cgo
	"s3proxy/internal/store"
)

// Entry is the aggregate view the frontend consumes: per-key metadata from
// the name layer joined with content facts (size, etag, pool placement)
// from the resource layer.
type Entry struct {
	ID           string // content id (sha256 hex)
	Pool         string // pool name physically holding the bytes
	Size         int64
	ETag         string // quoted, as S3 clients expect
	ContentType  string
	StorageClass string
	Metadata     map[string]string // x-amz-meta-* (per key)
	LastModified time.Time         // when this KEY was last written
	LastAccess   time.Time         // last read of this KEY
}

// PutOpts groups per-write options from the frontend.
type PutOpts struct {
	ContentType  string
	ETag         string // multipart composite etag override
	MD5Hex       string // expected content digest (from Content-MD5); empty = no check
	Metadata     map[string]string
	StorageClass string
	IfMatch      string // conditional PUT: require current object ETag to match
	IfNoneMatch  string // conditional PUT: "*" requires absent, or ETag must not match
}

// ErrBadDigest reports that the client-supplied Content-MD5 did not match
// the ingested bytes; the write was refused and no state was changed.
var ErrBadDigest = errors.New("bad digest")

// ErrPreconditionFailed reports that a conditional write precondition
// (If-Match / If-None-Match) was not satisfied under the key lock.
var ErrPreconditionFailed = errors.New("precondition failed")

// etagMatches compares a client-supplied ETag list (comma-separated, quoted or
// unquoted, with "*" as wildcard) against a stored ETag.
func etagMatches(list, etag string) bool {
	ours := strings.Trim(etag, `"`)
	valid := ours != ""
	for _, item := range strings.Split(list, ",") {
		t := strings.TrimSpace(strings.Trim(item, `"`))
		if t == "*" || (valid && strings.EqualFold(t, ours)) {
			return true
		}
	}
	return false
}

// Config defines the tiering policy.
type Config struct {
	Hot             string        // pool name receiving all writes
	Cold            []string      // drain targets, tried round-robin
	ColdAfter       time.Duration // idle time before a resource qualifies as cold
	ScanInterval    time.Duration // migration loop period
	MaxHotBytes     int64         // 0 = unlimited; else evict oldest hot resources over quota
	PromoteOnAccess bool          // read a cold resource -> move it back to hot
}

// objRow is the name layer: one row per key.
type objRow struct {
	ID           string
	ContentType  string
	StorageClass string
	Metadata     map[string]string
	LastModified time.Time
	LastAccess   time.Time
}

// resRow is the content layer: one row per unique bytes.
type resRow struct {
	Pool         string
	Refs         int
	Size         int64
	ETag         string
	LastModified time.Time
	LastAccess   time.Time // max of referencing keys' access
}

// overrides carries the runtime policy knobs set through the control table
// by an external admin process; nil fields mean "use the Config value".
// Swapped atomically; the polling loop publishes a new struct on change.
type overrides struct {
	ColdAfter       *time.Duration
	MaxHotBytes     *int64
	PromoteOnAccess *bool
}

// TieredStore mediates frontend operations across the configured pools.
type TieredStore struct {
	pools map[string]store.Store
	cfg   Config
	now   func() time.Time

	statePath    string
	sentinelPath string // statePath + ".ctl": touch = external control input
	db           *sql.DB
	mu           sync.RWMutex
	idx          map[string]*objRow // "bucket/key" -> name row
	res          map[string]*resRow // content id -> resource row
	buckets      map[string]time.Time

	upObj     *sql.Stmt
	delObj    *sql.Stmt
	upRes     *sql.Stmt
	delRes    *sql.Stmt
	upBucket  *sql.Stmt
	delBucket *sql.Stmt

	keyLocks lockTable // name locks; see lockTable. Never re-entered
	// (documented promote deadlock history: transfer used to be called
	// while holding a key lock).
	// rr is atomic: it is advanced from TWO goroutines — the migration
	// loop (RunOnce) and the external-command consumer (execCommand) —
	// so a plain uint64 was a data race (benign in effect, still a race
	// under -race; discovered in the 2026-08 review).
	rr atomic.Uint64 // round-robin cursor across cold pools

	// External control state, owned by the polling loop (except autoOn
	// which the Run loop reads and test code flips via control rows):
	autoOn atomic.Bool // false = background migration loop is paused
	ovMu   sync.Mutex  // serializes read-modify-write updates to ov & control table
	ov     atomic.Pointer[overrides]

	// promoBusy dedupes in-flight read-through promotions per content id.
	// Discovery background: 2026-08 review — GetObject launched one
	// `go t.promote(...)` per cold read, so a read storm (bulk download of
	// a cold bucket) spawned one goroutine and one full transfer per
	// request; every transfer re-copied the bytes before the row flip
	// serialized them. startPromote collapses those onto one transfer.
	promoMu   sync.Mutex
	promoBusy map[string]bool
	closed    bool

	stopCtx    context.Context
	stopCancel context.CancelFunc
	bgWG       sync.WaitGroup
	closeOnce  sync.Once

	// Batched async touch persistence: Get()/Head() update in-memory LastAccess
	// and queue dirty timestamps without blocking reads on synchronous SQLite writes.
	touchMu       sync.Mutex
	dirtyObjTouch map[string]time.Time
	dirtyResTouch map[string]time.Time
}

// SetNow injects a test clock. Not for production use.
func (t *TieredStore) SetNow(fn func() time.Time) { t.now = fn }

// prepareStatements (re)creates the six write-through statement handles on
// t.db. Called at New() and AGAIN after the corrupt-index recovery reopens
// the database: the first batch is bound to the closed connection, and
// leaving them dead would make every subsequent write fail with "database
// is closed" — the recovery path would silently turn the proxy read-only.
// Discovery background: 2026-08 review — the reopen branch never
// re-prepared, so a recovered proxy 500ed on all mutations (PUT/COPY/
// DELETE) until restarted.
func (t *TieredStore) prepareStatements() error {
	statements := map[string]**sql.Stmt{
		"upObj":     &t.upObj,
		"delObj":    &t.delObj,
		"upRes":     &t.upRes,
		"delRes":    &t.delRes,
		"upBucket":  &t.upBucket,
		"delBucket": &t.delBucket,
	}
	for name, stmt := range statements {
		var err error
		*stmt, err = t.db.Prepare(stmtSQL(name))
		if err != nil {
			return fmt.Errorf("tier: prepare %s: %w", name, err)
		}
	}
	return nil
}

// openDB opens (creating if needed) the SQLite index store with WAL mode
// and a single connection. Single connection matters: SQLite serializes
// writers with SQLITE_BUSY under a pooled connection set, and every write
// here is a hot-path row upsert — one connection keeps them lock-free and
// ordered. WAL allows concurrent readers on other connections later.
func openDB(path string) (*sql.DB, error) {
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

const schemaSQL = `
CREATE TABLE IF NOT EXISTS objects (
  fk            TEXT PRIMARY KEY,
  id            TEXT NOT NULL,
  content_type  TEXT NOT NULL DEFAULT '',
  storage_class TEXT NOT NULL DEFAULT '',
  metadata      TEXT NOT NULL DEFAULT '',
  last_modified TEXT NOT NULL,
  last_access   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS resources (
  id            TEXT PRIMARY KEY,
  pool          TEXT NOT NULL,
  refs          INTEGER NOT NULL,
  size          INTEGER NOT NULL,
  etag          TEXT NOT NULL DEFAULT '',
  last_modified TEXT NOT NULL,
  last_access   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS buckets (
  bucket  TEXT PRIMARY KEY,
  created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS control (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS commands (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  verb TEXT NOT NULL,
  arg  TEXT NOT NULL DEFAULT ''
);
CREATE VIEW IF NOT EXISTS v_cold_status AS
SELECT id, pool, refs, size, etag,
       last_modified, last_access,
       CAST(strftime('%s','now') AS INTEGER)
         - CAST(strftime('%s', last_access) AS INTEGER) AS idle_seconds
FROM resources;`

// New creates the tiered store. The index lives in the SQLite file at
// statePath. If the file is missing or unreadable (corrupt), the content
// layer is rebuilt by listing every pool; the name layer (key -> id,
// buckets) cannot be recovered from content addressing and is lost —
// documented in the package comment.
func New(pools []store.Store, cfg Config, statePath string) (*TieredStore, error) {
	_, statErr := os.Stat(statePath)
	needsRebuild := errors.Is(statErr, os.ErrNotExist)

	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		return nil, err
	}
	db, err := openDB(statePath)
	if err != nil {
		return nil, err
	}
	stopCtx, stopCancel := context.WithCancel(context.Background())
	t := &TieredStore{
		pools:      make(map[string]store.Store, len(pools)),
		cfg:        cfg,
		now:        time.Now,
		statePath:  statePath,
		db:         db,
		idx:        make(map[string]*objRow),
		res:        make(map[string]*resRow),
		buckets:    make(map[string]time.Time),
		keyLocks:   lockTable{locks: make(map[string]*lockEntry)},
		promoBusy:  make(map[string]bool),
		stopCtx:    stopCtx,
		stopCancel: stopCancel,
	}
	t.autoOn.Store(true) // auto migration starts enabled; control can pause
	// Ensure the sentinel exists so the watcher can attach to it; existing
	// file is left untouched (its mtime is the "admin wrote rows" signal).
	sentinel := statePath + ".ctl"
	if f, err := os.OpenFile(sentinel, os.O_CREATE, 0o600); err == nil {
		f.Close()
		t.sentinelPath = sentinel
	} else {
		return nil, fmt.Errorf("tier: create sentinel %s: %w", sentinel, err)
	}
	for _, p := range pools {
		t.pools[p.Name()] = p
	}
	if _, ok := t.pools[cfg.Hot]; !ok {
		db.Close()
		return nil, fmt.Errorf("tier: hot pool %q not found", cfg.Hot)
	}
	for _, name := range cfg.Cold {
		if name == cfg.Hot {
			// transfer(hot→hot) destroys the only copy: it re-puts the
			// object onto itself, flips the row (a no-op), then deletes
			// the source — the index still claims the object exists, but
			// reads 404 forever and heal() finds nothing. Discovery
			// background: 2026-08 review — verified end-to-end with an
			// s3-admin migrate; RunOnce (idle/quota) hits the same path
			// when a misconfigured cold list names the hot pool. The
			// config validate() in cmd/s3-proxy rejects this earlier; the
			// tier New() guard protects programmatic users too.
			db.Close()
			return nil, fmt.Errorf("tier: cold pool %q is also the hot pool (data loss on migration)", name)
		}
		if _, ok := t.pools[name]; !ok {
			db.Close()
			return nil, fmt.Errorf("tier: cold pool %q not found", name)
		}
	}
	if _, err := db.Exec(schemaSQL); err != nil {
		db.Close()
		return nil, fmt.Errorf("tier: init schema: %w", err)
	}
	if err := t.prepareStatements(); err != nil {
		db.Close()
		return nil, err
	}
	if !needsRebuild {
		if err := t.loadIndex(); err != nil {
			log.Printf("tier: index rebuild (load failed: %v)", err)
			db.Close()
			// Remove the corrupt database AND its WAL sidecars: a
			// stale -wal file left behind can mislead a fresh
			// database opened at the same path (checksummed against
			// the deleted file). Discovery background: code review —
			// the old code removed only tier.db.
			for _, p := range []string{statePath, statePath + "-wal", statePath + "-shm"} {
				if rmErr := os.Remove(p); rmErr != nil && !os.IsNotExist(rmErr) {
					return nil, fmt.Errorf("tier: removing corrupt db %s: %w", p, rmErr)
				}
			}
			t.db, err = openDB(statePath)
			if err != nil {
				return nil, err
			}
			if _, err := t.db.Exec(schemaSQL); err != nil {
				t.db.Close()
				return nil, fmt.Errorf("tier: recreate schema: %w", err)
			}
			// The statement handles were prepared against the closed
			// connection; without re-preparing, every upsert fails after
			// recovery (see prepareStatements).
			if err := t.prepareStatements(); err != nil {
				t.db.Close()
				return nil, err
			}
			needsRebuild = true
		}
	}
	if needsRebuild {
		log.Printf("tier: index rebuild (fresh or lost state)")
		if err := t.Rebuild(); err != nil {
			return nil, err
		}
	}
	// Refs were loaded from disk; fix any inconsistency left by a crash or
	// a pre-fix version. Not run after Rebuild: there the refcount is
	// unknowable by design (refs=-1).
	if !needsRebuild {
		if err := t.reconcileRefs(); err != nil {
			return nil, fmt.Errorf("tier: reconcile refs: %w", err)
		}
	}
	// Apply persisted control rows immediately: a leftover auto_enabled=0
	// must survive a restart (e.g. maintenance window already paused).
	t.consumeControl(context.Background())
	return t, nil
}

// stmtSQL returns the SQL text for a prepared statement name.
func stmtSQL(name string) string {
	switch name {
	case "upObj":
		return `INSERT INTO objects (fk, id, content_type, storage_class, metadata, last_modified, last_access)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(fk) DO UPDATE SET
  id=excluded.id, content_type=excluded.content_type,
  storage_class=excluded.storage_class, metadata=excluded.metadata,
  last_modified=excluded.last_modified, last_access=excluded.last_access`
	case "delObj":
		return `DELETE FROM objects WHERE fk = ?`
	case "upRes":
		return `INSERT INTO resources (id, pool, refs, size, etag, last_modified, last_access)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
  pool=excluded.pool, refs=excluded.refs, size=excluded.size, etag=excluded.etag,
  last_modified=excluded.last_modified, last_access=excluded.last_access`
	case "delRes":
		return `DELETE FROM resources WHERE id = ?`
	case "upBucket":
		// created is immutable once recorded: overwriting it on every
		// write would drift ListBuckets' CreationDate forward with each
		// PUT. Only CreateBucket/first-seen call this, so DO NOTHING is
		// the whole statement. Discovery background: 2026-08 review,
		// second pass — the upsert refreshed created per put.
		return `INSERT INTO buckets (bucket, created) VALUES (?, ?)
ON CONFLICT(bucket) DO NOTHING`
	case "delBucket":
		return `DELETE FROM buckets WHERE bucket = ?`
	}
	panic("unknown stmt " + name)
}

func (t *TieredStore) hot() store.Store { return t.pools[t.cfg.Hot] }
func (t *TieredStore) colds() []store.Store {
	res := make([]store.Store, 0, len(t.cfg.Cold))
	for _, n := range t.cfg.Cold {
		res = append(res, t.pools[n])
	}
	return res
}

// allPools returns every configured pool in probe order (hot first).
// Nil entries are skipped: after a config change dropped a pool, the map
// lookups t.hot()/t.colds() yield nil for the removed names, and sweepAll
// and heal iterate this slice — calling methods on the nil stores would
// panic. Discovery background: 2026-08 review — heal's missing-pool path
// dereferenced a nil store from allPools.
func (t *TieredStore) allPools() []store.Store {
	res := []store.Store{t.hot()}
	res = append(res, t.colds()...)
	out := res[:0]
	for _, p := range res {
		if p != nil {
			out = append(out, p)
		}
	}
	return out
}

func fullKey(bucket, key string) string { return bucket + "/" + key }

func splitKey(fk string) (bucket, key string) {
	b, rest, _ := strings.Cut(fk, "/")
	return b, rest
}

// lockTable is a refcounted mutex table. Entries are removed once the last
// holder or waiter unlocks, so a long-running proxy does not accumulate one
// mutex per key ever touched (the sync.Map predecessor did: millions of
// keys left millions of live mutexes).
type lockTable struct {
	mu    sync.Mutex
	locks map[string]*lockEntry
}

type lockEntry struct {
	mu   sync.Mutex
	refs int
}

// lock acquires the lock for name and returns the release func. The entry
// stays in the table while refs > 0: waiters increment refs BEFORE blocking
// on the mutex, so an entry is removed only when nobody holds or waits on
// it — a later lock for the same name can then never be racing a removal
// (which would split one logical lock into two mutexes).
func (lt *lockTable) lock(name string) func() {
	lt.mu.Lock()
	e := lt.locks[name]
	if e == nil {
		e = &lockEntry{}
		lt.locks[name] = e
	}
	e.refs++
	lt.mu.Unlock()

	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		lt.mu.Lock()
		e.refs--
		if e.refs == 0 {
			delete(lt.locks, name)
		}
		lt.mu.Unlock()
	}
}

// lockKey serializes mutations per lock name. Namespaces: "bucket/key" for
// name-layer ops (Put/Delete/Copy of one key) and the content id for
// resource-layer ops (register/transfer/refcount). Callers must never call
// it twice in one goroutine on the same name: the underlying mutex is not
// reentrant, and a promote deadlock built on that mistake is documented at
// promote.
func (t *TieredStore) lockKey(name string) func() {
	return t.keyLocks.lock(name)
}

// ---------------------------------------------------------------------------
// index persistence

// tsString encodes a time for the DB (UTC RFC3339Nano).
func tsString(tt time.Time) string { return tt.UTC().Format(time.RFC3339Nano) }

func parseTS(s string) (time.Time, error) { return time.Parse(time.RFC3339Nano, s) }

func (t *TieredStore) loadIndex() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	rows, err := t.db.Query(`SELECT fk, id, content_type, storage_class, metadata, last_modified, last_access FROM objects`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var fk, id, ct, sc, meta, lm, la string
		if err := rows.Scan(&fk, &id, &ct, &sc, &meta, &lm, &la); err != nil {
			return err
		}
		o := &objRow{ID: id, ContentType: ct, StorageClass: sc}
		if meta != "" {
			json.Unmarshal([]byte(meta), &o.Metadata)
		}
		if v, err := parseTS(lm); err == nil {
			o.LastModified = v
		}
		if v, err := parseTS(la); err == nil {
			o.LastAccess = v
		}
		t.idx[fk] = o
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()

	rrows, err := t.db.Query(`SELECT id, pool, refs, size, etag, last_modified, last_access FROM resources`)
	if err != nil {
		return err
	}
	defer rrows.Close()
	for rrows.Next() {
		var id, pool, etag, lm, la string
		var refs int
		var size int64
		if err := rrows.Scan(&id, &pool, &refs, &size, &etag, &lm, &la); err != nil {
			return err
		}
		r := &resRow{Pool: pool, Refs: refs, Size: size, ETag: etag}
		if v, err := parseTS(lm); err == nil {
			r.LastModified = v
		}
		if v, err := parseTS(la); err == nil {
			r.LastAccess = v
		}
		t.res[id] = r
	}
	if err := rrows.Err(); err != nil {
		return err
	}
	rrows.Close()

	brows, err := t.db.Query(`SELECT bucket, created FROM buckets`)
	if err != nil {
		return err
	}
	defer brows.Close()
	for brows.Next() {
		var b, created string
		if err := brows.Scan(&b, &created); err != nil {
			return err
		}
		if v, err := parseTS(created); err == nil {
			t.buckets[b] = v
		}
	}
	return brows.Err()
}

// upsertObjLocked / delObjLocked / upsertResLocked / delResLocked /
// upBucketLocked / delBucketLocked: write-through mirror rows. Callers hold
// t.mu (and usually a business lock as well; t.mu is always the inner lock
// so lock ordering is uniform).
func (t *TieredStore) upsertObjLocked(fk string, o *objRow) error {
	meta := ""
	if len(o.Metadata) > 0 {
		if b, err := json.Marshal(o.Metadata); err == nil {
			meta = string(b)
		}
	}
	_, err := t.upObj.Exec(fk, o.ID, o.ContentType, o.StorageClass, meta, tsString(o.LastModified), tsString(o.LastAccess))
	return err
}

func (t *TieredStore) delObjLocked(fk string) error {
	_, err := t.delObj.Exec(fk)
	return err
}

func (t *TieredStore) upsertResLocked(id string, r *resRow) error {
	_, err := t.upRes.Exec(id, r.Pool, r.Refs, r.Size, r.ETag, tsString(r.LastModified), tsString(r.LastAccess))
	return err
}

func (t *TieredStore) delResLocked(id string) error {
	_, err := t.delRes.Exec(id)
	return err
}

func (t *TieredStore) upBucketLocked(bucket string, created time.Time) error {
	_, err := t.upBucket.Exec(bucket, tsString(created))
	return err
}

func (t *TieredStore) delBucketLocked(bucket string) error {
	_, err := t.delBucket.Exec(bucket)
	return err
}

// Rebuild reconstructs the CONTENT layer from the pools; the name layer is
// unrecoverable from content addressing (documented in the package
// comment), so it logs a warning and starts empty. Resources come back with
// refs=0: they are unreferenced orphans until a future upload of the same
// content dedups into them. Duplicates across pools resolve to the newest
// LastModified; on ties the FIRST-listed pool wins — colds are listed
// before hot, so a tie keeps the cold copy. (The comment once claimed "hot
// wins ties"; the implementation always kept the first-seen row, and
// keeping the cold copy is also the right call: the cold copy is the
// canonical one after a migration, while the hot duplicate is an orphan
// that sweepAll clears when the id eventually dies.)
func (t *TieredStore) Rebuild() error {
	seen := make(map[string]*resRow)
	for _, p := range append(t.colds(), t.hot()) {
		startAfter := ""
		for {
			pg, err := p.List(context.Background(), "", startAfter, 1000)
			if err != nil {
				// A missing backend bucket (fresh s3 pool, never
				// EnsureBucket'ed) reports ErrNotFound — it has no
				// entries, so treat it as an empty pool instead of
				// refusing to start. Discovery background: 2026-08
				// review — a fresh deployment with uncreated cold
				// buckets died in Rebuild with "rebuild list ... not
				// found", before any API call could create them.
				// CreateBucket/PutObject's EnsureBucket later fixes the
				// bucket up.
				if errors.Is(err, store.ErrNotFound) {
					log.Printf("tier: rebuild: pool %s bucket not found, treating as empty", p.Name())
					break
				}
				return fmt.Errorf("tier: rebuild list %s: %w", p.Name(), err)
			}
			for _, it := range pg.Entries {
				// Stray temporary keys (interrupted content-hash writes)
				// are never resource names.
				if strings.HasPrefix(it.Key, store.TmpPrefix) {
					continue
				}
				prev, ok := seen[it.Key]
				if !ok || it.LastModified.After(prev.LastModified) {
					seen[it.Key] = &resRow{
						Pool:         p.Name(),
						Refs:         -1, // unknowable: name layer is lost
						Size:         it.Size,
						ETag:         it.ETag,
						LastModified: it.LastModified,
						LastAccess:   it.LastModified,
					}
				}
			}
			if !pg.IsTruncated || pg.NextToken == "" {
				break
			}
			startAfter = pg.NextToken
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	tx, err := t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM resources`); err != nil {
		return err
	}
	for id, r := range seen {
		if _, err := tx.Exec(`INSERT INTO resources (id, pool, refs, size, etag, last_modified, last_access) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			id, r.Pool, r.Refs, r.Size, r.ETag, tsString(r.LastModified), tsString(r.LastAccess)); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	t.res = seen
	t.idx = make(map[string]*objRow)
	t.buckets = make(map[string]time.Time)
	t.touchMu.Lock()
	t.dirtyObjTouch = nil
	t.dirtyResTouch = nil
	t.touchMu.Unlock()
	log.Printf("tier: rebuild: name layer lost (keys/buckets unrecoverable from content ids)")
	log.Printf("tier: rebuild: %d resources marked refs=-1 (refcount unknowable, bytes kept)", len(seen))
	return nil
}

// ---------------------------------------------------------------------------
// object operations

// store.TmpPrefix names in-flight content-hash writes (shared with the
// pool sweeps: every pool reclaims stale "tmp/<hex>" entries by age, and
// Rebuild skips the namespace). Bytes stream to "tmp/<nonce>"; once the
// sha256 is known the entry is renamed to the id (or deleted on a dedup
// hit).
func newTmpKey() string {
	var b [16]byte
	rand.Read(b[:])
	return store.TmpPrefix + hex.EncodeToString(b[:])
}

// contentID returns a sha256 writer; the id is a function of the object
// bytes, always (multipart composite etags are stored on the resource, not
// used as the id).
func contentID() hash.Hash { return sha256.New() }

// PutObject stream-writes into the hot pool under a temporary key while
// hashing the bytes, then finalizes the content-addressed registration:
//
//   - existing id (dedup hit): temp bytes are deleted, refcount++.
//   - new id: temp is renamed to the id, resource row created, refs=1.
//
// Whatever the old mapping of this key was is released afterwards
// (refcount--; the resource is deleted when its refcount reaches zero,
// which also removes the bytes from every pool). Registration and release
// serialize on the content-id lock; the key lock serializes concurrent
// writes to the same key.
func (t *TieredStore) PutObject(ctx context.Context, bucket, key string, r io.Reader, size int64, opts PutOpts) (Entry, error) {
	fk := fullKey(bucket, key)
	// NO key lock during the stream: the id is only known after the bytes
	// have been hashed, and every concurrent PUT of this key streams to
	// its own unique temp key, so nothing on the name layer needs
	// serializing yet. The key lock is taken right before the mapping swap
	// below (last-writer-wins). Discovery background: the lock used to
	// wrap the whole body upload, so a slow client's multi-GB PUT blocked
	// every other write to the same key for the entire transfer.
	hot := t.hot()
	// Ensure the resource bucket on the pool. Content-addressed resources
	// live in a fixed "data" namespace: prefix-mode S3 pools map it to
	// their configured bucket; per-bucket pools are rejected in config.
	if err := hot.EnsureBucket(ctx, "data"); err != nil {
		return Entry{}, err
	}

	tmpKey := newTmpKey()
	h := contentID()
	hashed := io.TeeReader(r, h)
	// When the client supplied a Content-MD5 we ALSO compute the MD5 while
	// streaming (a second tee on the same bytes; the digest is only used
	// for this check). The sha256 id is the content-address key, NOT the
	// digest the client means: comparing MD5Hex against it would fail on
	// every upload, correct or not (hex lengths differ, 32 vs 64).
	md5h := md5.New()
	if opts.MD5Hex != "" {
		hashed = io.TeeReader(hashed, md5h)
	}
	info, err := hot.Put(ctx, tmpKey, hashed, size, opts.ContentType, store.PutOptions{
		ETag:              opts.ETag,
		StorageClass:      opts.StorageClass,
		RequestedMetadata: opts.Metadata,
	})
	if err != nil {
		return Entry{}, err
	}
	id := hex.EncodeToString(h.Sum(nil))
	if opts.ETag != "" {
		info.ETag = opts.ETag
	}
	// Content-MD5 pre-commit check: the digest of the bytes we just
	// ingested must match what the client claimed — otherwise refuse the
	// write BEFORE any refcount/old-content bookkeeping, so the previous
	// object stays intact (AWS semantics).
	// Discovery background: the old code accepted the write and the API
	// layer deleted the *whole object* (including the old bytes) after the
	// fact, turning a failed overwrite into a 404; a later attempt to
	// compare against the sha256 id rejected every upload with a correct
	// digest (32-char hex vs 64-char hex can never be equal).
	if opts.MD5Hex != "" && !strings.EqualFold(opts.MD5Hex, hex.EncodeToString(md5h.Sum(nil))) {
		if err := hot.Delete(ctx, tmpKey); err != nil {
			log.Printf("tier: bad-digest tmp cleanup: %v", err)
		}
		return Entry{}, ErrBadDigest
	}

	unlockKey := t.lockKey(fk)
	defer unlockKey()

	// Atomic conditional PUT check under lockKey(fk) + t.mu.Lock().
	if opts.IfNoneMatch != "" || opts.IfMatch != "" {
		t.mu.Lock()
		oldObj, hasOldObj := t.idx[fk]
		var oldETag string
		hasCurrent := false
		if hasOldObj {
			if oldRes, ok := t.res[oldObj.ID]; ok {
				hasCurrent = true
				oldETag = oldRes.ETag
			}
		}
		precondFail := false
		if inm := strings.TrimSpace(opts.IfNoneMatch); inm != "" {
			if hasCurrent && etagMatches(inm, oldETag) {
				precondFail = true
			}
		}
		if !precondFail {
			if im := strings.TrimSpace(opts.IfMatch); im != "" {
				if !hasCurrent || !etagMatches(im, oldETag) {
					precondFail = true
				}
			}
		}
		t.mu.Unlock()
		if precondFail {
			if err := hot.Delete(ctx, tmpKey); err != nil {
				log.Printf("tier: precondition-failed tmp cleanup: %v", err)
			}
			return Entry{}, ErrPreconditionFailed
		}
	}

	// Order matters: key lock BEFORE the content lock, same as every other
	// op (DeleteObject, CopyObject) — taking them the other way around
	// would ABBA-deadlock against a concurrent DeleteObject of this key.
	unlockRes := t.lockKey(id)
	// NOTE: no defer — this lock is released explicitly after the
	// registration and name-layer commit section, before the old-content
	// release (never hold two content locks at once).

	t.mu.RLock()
	existing, exists := t.res[id]
	oldID := ""
	if old, ok := t.idx[fk]; ok {
		oldID = old.ID
	}
	t.mu.RUnlock()

	now := t.now()
	if exists {
		// Dedup hit: the bytes are already registered; drop the copy we
		// just streamed and bump the refcount below.
		if err := hot.Delete(ctx, tmpKey); err != nil {
			log.Printf("tier: dedup tmp cleanup: %v", err)
		}
	} else {
		if err := renameInPool(hot, ctx, tmpKey, id); err != nil {
			unlockRes()
			return Entry{}, err
		}
		// Refs is set to 1 AT CONSTRUCTION: the row must never be visible
		// in the map with refs=0, or a sweep could take it for an orphan
		// (readers that skip the content lock — heal, touch — copy the
		// row wholesale and could record a stale 0 over a live object).
		existing = &resRow{
			Pool:         hot.Name(),
			Refs:         1,
			Size:         info.Size,
			ETag:         info.ETag,
			LastModified: now,
			LastAccess:   now,
		}
	}

	o := &objRow{
		ID:           id,
		ContentType:  opts.ContentType,
		StorageClass: opts.StorageClass,
		Metadata:     opts.Metadata,
		LastModified: now,
		LastAccess:   now,
	}
	if o.StorageClass == "" {
		o.StorageClass = "STANDARD"
	}
	if o.ContentType == "" {
		o.ContentType = "application/octet-stream"
	}

	// Reference accounting and name-layer commit happen together under t.mu
	// BEFORE releasing oldID (eliminating the concurrent 404 / crash-loss
	// overwrite window). All SQLite writes execute before mutating in-memory
	// maps so a DB failure never diverges memory from disk.
	t.mu.Lock()
	needResUpsert := !exists || oldID != id
	var newRefs int
	if exists && oldID != id {
		// A refs=-1 row (refcount unknowable after an index rebuild)
		// becomes 1: THIS key now provably references the content.
		newRefs = existing.Refs
		if newRefs < 0 {
			newRefs = 0
		}
		newRefs++
		candRes := *existing
		candRes.Refs = newRefs
		if err := t.upsertResLocked(id, &candRes); err != nil {
			t.mu.Unlock()
			unlockRes()
			return Entry{}, err
		}
	} else if !exists {
		if err := t.upsertResLocked(id, existing); err != nil {
			t.mu.Unlock()
			unlockRes()
			return Entry{}, err
		}
	}
	if err := t.upsertObjLocked(fk, o); err != nil {
		t.mu.Unlock()
		unlockRes()
		return Entry{}, err
	}
	_, bucketExists := t.buckets[bucket]
	firstSeen := !bucketExists
	if firstSeen {
		if err := t.upBucketLocked(bucket, now); err != nil {
			t.mu.Unlock()
			unlockRes()
			return Entry{}, err
		}
	}
	// All SQLite writes succeeded; commit in-memory state.
	if exists && oldID != id {
		existing.Refs = newRefs
	} else if !exists {
		t.res[id] = existing
	}
	if needResUpsert {
		t.clearDirtyResTouch(id)
	}
	t.idx[fk] = o
	t.clearDirtyObjTouch(fk)
	if firstSeen {
		t.buckets[bucket] = now
	}
	// Snapshot the resource facts for the Entry INSIDE the same critical
	// section: reading them after the unlock would race transfer/heal
	// repointing the row (torn Pool/Size/ETag in the response).
	e := Entry{
		ID:           id,
		Pool:         existing.Pool,
		Size:         existing.Size,
		ETag:         existing.ETag,
		ContentType:  o.ContentType,
		StorageClass: o.StorageClass,
		Metadata:     o.Metadata,
		LastModified: now,
		LastAccess:   now,
	}
	t.mu.Unlock()

	// Release the new-id lock before touching the old content: never hold
	// two content locks (two concurrent overwrites swapping each other's
	// content would deadlock). releaseContent re-checks the map under the
	// old-id lock, so a concurrent re-registration of the old id either
	// bumps refs before us or blocks until our sweep is done.
	unlockRes()
	if oldID != "" && oldID != id {
		if err := t.releaseContent(ctx, oldID); err != nil {
			// The new mapping is already committed in memory and SQLite.
			// Failing the response now would report a write that succeeded,
			// and any stale refcount is repaired by reconcileRefs at restart.
			log.Printf("tier: put %s: release old content: %v", fk, err)
		}
	}
	return e, nil
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// renameInPool moves a temporary key to its final content-id key, using the
// plugin's native rename when available and copy+delete otherwise.
func renameInPool(p store.Store, ctx context.Context, fromKey, toKey string) error {
	if rn, ok := p.(store.Renamer); ok {
		return rn.Rename(ctx, fromKey, toKey)
	}
	res, err := p.Get(ctx, fromKey, store.Range{Start: 0, End: -1})
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if _, err := p.Put(ctx, toKey, res.Body, res.Info.Size, res.Info.ContentType, store.PutOptions{}); err != nil {
		return err
	}
	return p.Delete(ctx, fromKey)
}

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
				r.Refs = want
				if err := t.upsertResLocked(id, r); err != nil {
					return err
				}
			}
			continue
		}
		if r.Refs == want {
			continue
		}
		log.Printf("tier: reconcile refs %s: %d -> %d", shortID(id), r.Refs, want)
		r.Refs = want
		if err := t.upsertResLocked(id, r); err != nil {
			return err
		}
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

// CopyObject (S3 CopyObject / the dedup fast path): the destination is a
// mapping insert referencing the source content id — zero bytes moved.
func (t *TieredStore) CopyObject(ctx context.Context, dstBucket, dstKey, srcBucket, srcKey string) (Entry, error) {
	fk := fullKey(dstBucket, dstKey)
	unlock := t.lockKey(fk)
	defer unlock()

	t.mu.RLock()
	src, ok := t.idx[fullKey(srcBucket, srcKey)]
	t.mu.RUnlock()
	if !ok {
		return Entry{}, store.ErrNotFound
	}
	id := src.ID

	unlockRes := t.lockKey(id)
	// NOTE: no defer — released explicitly before the old-content release
	// (never hold two content locks at once).

	t.mu.Lock()
	cur, ok := t.res[id]
	if !ok {
		t.mu.Unlock()
		unlockRes()
		return Entry{}, store.ErrNotFound
	}
	now := t.now()
	oldID := ""
	if old, hasOld := t.idx[fk]; hasOld {
		oldID = old.ID
	}

	// Reference accounting, same rule as PutObject: only bump when the
	// destination key does not already reference this content
	// (oldID == id: identical overwrite/self-copy, net zero). Discovery
	// background: the old code bumped unconditionally and released the
	// old id inside the same critical section while holding the NEW id
	// lock — refcount inflation on self-copy plus an ABBA deadlock window
	// when two copies swap content.
	var newRefs int
	if oldID != id {
		// Same refs<0 promotion rule as PutObject: after an index rebuild
		// the refcount is unknowable (-1); this copy proves one reference.
		newRefs = cur.Refs
		if newRefs < 0 {
			newRefs = 0
		}
		newRefs++
		candRes := *cur
		candRes.Refs = newRefs
		if err := t.upsertResLocked(id, &candRes); err != nil {
			t.mu.Unlock()
			unlockRes()
			return Entry{}, err
		}
	}
	e := Entry{
		ID:           id,
		Pool:         cur.Pool,
		Size:         cur.Size,
		ETag:         cur.ETag,
		ContentType:  src.ContentType,
		StorageClass: src.StorageClass,
		Metadata:     src.Metadata,
		LastModified: now,
		LastAccess:   now,
	}
	o := &objRow{
		ID:           id,
		ContentType:  src.ContentType,
		StorageClass: src.StorageClass,
		Metadata:     src.Metadata,
		LastModified: now,
		LastAccess:   now,
	}
	if e.StorageClass == "" {
		e.StorageClass = "STANDARD"
		o.StorageClass = "STANDARD"
	}
	if e.ContentType == "" {
		e.ContentType = "application/octet-stream"
		o.ContentType = "application/octet-stream"
	}
	if err := t.upsertObjLocked(fk, o); err != nil {
		t.mu.Unlock()
		unlockRes()
		return Entry{}, err
	}
	_, dstBucketExists := t.buckets[dstBucket]
	firstSeen := !dstBucketExists
	if firstSeen {
		if err := t.upBucketLocked(dstBucket, now); err != nil {
			t.mu.Unlock()
			unlockRes()
			return Entry{}, err
		}
	}
	// All SQLite writes succeeded; commit in-memory state.
	if oldID != id {
		cur.Refs = newRefs
		t.clearDirtyResTouch(id)
	}
	t.idx[fk] = o
	t.clearDirtyObjTouch(fk)
	if firstSeen {
		t.buckets[dstBucket] = now
	}
	t.mu.Unlock()

	// Drop the NEW id lock before releasing the OLD content (never hold
	// two content locks at once); releaseContent re-checks the map under
	// the old-id lock.
	unlockRes()
	if oldID != "" && oldID != id {
		if err := t.releaseContent(ctx, oldID); err != nil {
			// The mapping above is committed and the old refcount was
			// already decremented in memory; the stale DB mirror is
			// repaired by reconcileRefs at restart. Same rationale as the
			// PutObject path — a spurious failure would have reported a
			// copied write as failed.
			// Discovery background: 2026-08 review — see PutObject.
			log.Printf("tier: copy %s: release old content: %v", fk, err)
		}
	}
	return e, nil
}

// GetObject streams bytes of the resource behind a key. The per-key entry
// is resolved, the resource's pool serves the range; on a pool miss the
// index is healed by probing other pools (crashed migration recovery).
func (t *TieredStore) GetObject(ctx context.Context, bucket, key string, rng store.Range) (store.GetResult, Entry, error) {
	fk := fullKey(bucket, key)
	e, err := t.getEntry(fk)
	if err != nil {
		return store.GetResult{}, Entry{}, err
	}
	// The row's pool may have vanished from the config (pool removed while
	// the index still references it): nil-deref crash instead of a clean
	// error, or — the more useful recovery — heal repoints the row to a
	// pool that still holds the bytes. Discovery background: 2026-08
	// review — reads had no guard, unlike execCommand which checks `pool
	// no longer configured`; the first version returned an error before
	// the heal probe below could run, so a config change dropping a pool
	// made every resource of that pool unreadable even when the bytes
	// lived on in another pool.
	pool, ok := t.pools[e.Pool]
	if !ok {
		healed, hErr := t.heal(ctx, e.ID)
		if hErr != nil {
			return store.GetResult{}, e, fmt.Errorf("tier: pool %q no longer configured", e.Pool)
		}
		e.Pool = healed.Pool
		res, err := t.pools[healed.Pool].Get(ctx, e.ID, rng)
		if err != nil {
			return store.GetResult{}, e, err
		}
		t.touch(fk, e.ID)
		if t.promoteOnAccess() && e.Pool != t.cfg.Hot {
			t.startPromote(context.WithoutCancel(ctx), e.ID)
		}
		return res, e, nil
	}
	res, err := pool.Get(ctx, e.ID, rng)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			return store.GetResult{}, e, err
		}
		healed, hErr := t.heal(ctx, e.ID)
		if hErr != nil {
			return store.GetResult{}, e, store.ErrNotFound
		}
		e.Pool = healed.Pool
		res, err = t.pools[healed.Pool].Get(ctx, e.ID, rng)
		if err != nil {
			return store.GetResult{}, e, err
		}
	}
	t.touch(fk, e.ID)
	if t.promoteOnAccess() && e.Pool != t.cfg.Hot {
		// Detach from the request context: the client may hang up while
		// the read-through promotion is still copying, and a cancelled
		// promote never retries — the object would stay cold despite
		// PromoteOnAccess. Discovery background: code review — promote
		// inherited the request ctx, so a disconnect mid-transfer aborted
		// the copy every time.
		t.startPromote(context.WithoutCancel(ctx), e.ID)
	}
	return res, e, nil
}

// promoteOnAccess resolves the promote knob: control override wins over
// the config value.
func (t *TieredStore) promoteOnAccess() bool {
	promote := t.cfg.PromoteOnAccess
	if ov := t.ov.Load(); ov != nil && ov.PromoteOnAccess != nil {
		promote = *ov.PromoteOnAccess
	}
	return promote
}

// coldAfter resolves the idle threshold: control override wins over Config.
func (t *TieredStore) coldAfter() time.Duration {
	d := t.cfg.ColdAfter
	if ov := t.ov.Load(); ov != nil && ov.ColdAfter != nil {
		d = *ov.ColdAfter
	}
	return d
}

// maxHotBytes resolves the hot pool byte quota: control override wins over Config.
func (t *TieredStore) maxHotBytes() int64 {
	v := t.cfg.MaxHotBytes
	if ov := t.ov.Load(); ov != nil && ov.MaxHotBytes != nil {
		v = *ov.MaxHotBytes
	}
	return v
}

// HeadObject mirrors GetObject without a body.
func (t *TieredStore) HeadObject(ctx context.Context, bucket, key string) (Entry, error) {
	fk := fullKey(bucket, key)
	e, err := t.getEntry(fk)
	if err != nil {
		return e, err
	}
	// Same missing-pool recovery as GetObject: a config change dropping a
	// pool must not nil-deref on the read path, and the bytes may still
	// be live in another pool. Discovery background: 2026-08 review.
	pool, ok := t.pools[e.Pool]
	if !ok {
		healed, hErr := t.heal(ctx, e.ID)
		if hErr != nil {
			return e, fmt.Errorf("tier: pool %q no longer configured", e.Pool)
		}
		e.Pool = healed.Pool
		t.touch(fk, e.ID)
		return e, nil
	}
	_, err = pool.Head(ctx, e.ID)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			return e, err
		}
		healed, hErr := t.heal(ctx, e.ID)
		if hErr != nil {
			return e, store.ErrNotFound
		}
		e.Pool = healed.Pool
	}
	t.touch(fk, e.ID)
	return e, nil
}

// DeleteObject removes the key (name layer) and releases its content
// (refcount--; bytes swept from every pool at zero).
func (t *TieredStore) DeleteObject(ctx context.Context, bucket, key string) error {
	fk := fullKey(bucket, key)
	unlock := t.lockKey(fk)
	defer unlock()

	t.mu.Lock()
	o, ok := t.idx[fk]
	if !ok {
		t.mu.Unlock()
		return nil // S3 delete is idempotent
	}
	id := o.ID
	if err := t.delObjLocked(fk); err != nil {
		t.mu.Unlock()
		return err
	}
	delete(t.idx, fk)
	t.clearDirtyObjTouch(fk)
	t.mu.Unlock()

	// Name layer is gone; drop the content reference under the content-id
	// lock so the sweep cannot race a concurrent re-registration.
	return t.releaseContent(ctx, id)
}

func (t *TieredStore) getEntry(fk string) (Entry, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	o, ok := t.idx[fk]
	if !ok {
		return Entry{}, store.ErrNotFound
	}
	r, ok := t.res[o.ID]
	if !ok {
		// Mapping without content (lost resource row): surface as missing
		// and let reads heal or fail cleanly.
		return Entry{}, store.ErrNotFound
	}
	return Entry{
		ID:           o.ID,
		Pool:         r.Pool,
		Size:         r.Size,
		ETag:         r.ETag,
		ContentType:  o.ContentType,
		StorageClass: o.StorageClass,
		Metadata:     o.Metadata,
		LastModified: o.LastModified,
		LastAccess:   o.LastAccess,
	}, nil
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
				live.Pool = p.Name()
				err := t.upsertResLocked(id, live)
				snap := *live
				t.mu.Unlock()
				return &snap, err
			}
			t.mu.Unlock()
		}
	}
	return nil, store.ErrNotFound
}

func (t *TieredStore) clearDirtyObjTouch(fk string) {
	t.touchMu.Lock()
	delete(t.dirtyObjTouch, fk)
	t.touchMu.Unlock()
}

func (t *TieredStore) clearDirtyResTouch(id string) {
	t.touchMu.Lock()
	delete(t.dirtyResTouch, id)
	t.touchMu.Unlock()
}

// touch records an object read in memory and queues it for batched SQLite
// persistence (FlushTouches) instead of performing two synchronous SQLite
// writes while holding the global mutex on every GET.
func (t *TieredStore) touch(fk, id string) {
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	o, ok := t.idx[fk]
	if !ok {
		return
	}
	if now.After(o.LastAccess) {
		o.LastAccess = now
	}
	objTS := o.LastAccess
	updateRes := false
	var resTS time.Time
	if r, ok := t.res[id]; ok && now.After(r.LastAccess) {
		r.LastAccess = now
		resTS = now
		updateRes = true
	}

	t.touchMu.Lock()
	if t.dirtyObjTouch == nil {
		t.dirtyObjTouch = make(map[string]time.Time)
	}
	if prev, exists := t.dirtyObjTouch[fk]; !exists || objTS.After(prev) {
		t.dirtyObjTouch[fk] = objTS
	}
	if updateRes {
		if t.dirtyResTouch == nil {
			t.dirtyResTouch = make(map[string]time.Time)
		}
		if prev, exists := t.dirtyResTouch[id]; !exists || resTS.After(prev) {
			t.dirtyResTouch[id] = resTS
		}
	}
	t.touchMu.Unlock()
}

// FlushTouches persists queued read timestamps in a single SQLite transaction.
// Called periodically from Run() and once during Close().
func (t *TieredStore) FlushTouches() {
	t.touchMu.Lock()
	if len(t.dirtyObjTouch) == 0 && len(t.dirtyResTouch) == 0 {
		t.touchMu.Unlock()
		return
	}
	objs := t.dirtyObjTouch
	ress := t.dirtyResTouch
	t.dirtyObjTouch = make(map[string]time.Time)
	t.dirtyResTouch = make(map[string]time.Time)
	t.touchMu.Unlock()

	t.mu.RLock()
	db := t.db
	t.mu.RUnlock()
	if db == nil {
		return
	}
	err := flushTouchesTx(db, objs, ress)
	if err != nil {
		log.Printf("tier: flush touches: %v", err)
		t.requeueTouches(objs, ress)
	}
}

func flushTouchesTx(db *sql.DB, objs, ress map[string]time.Time) error {
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback()
	for fk, ts := range objs {
		s := tsString(ts)
		if _, err := tx.Exec(`UPDATE objects SET last_access = ? WHERE fk = ? AND last_access < ?`, s, fk, s); err != nil {
			return fmt.Errorf("obj %s: %w", fk, err)
		}
	}
	for id, ts := range ress {
		s := tsString(ts)
		if _, err := tx.Exec(`UPDATE resources SET last_access = ? WHERE id = ? AND last_access < ?`, s, id, s); err != nil {
			return fmt.Errorf("res %s: %w", shortID(id), err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

func (t *TieredStore) requeueTouches(objs, ress map[string]time.Time) {
	t.touchMu.Lock()
	defer t.touchMu.Unlock()
	if len(objs) > 0 {
		if t.dirtyObjTouch == nil {
			t.dirtyObjTouch = make(map[string]time.Time, len(objs))
		}
		for fk, ts := range objs {
			if prev, exists := t.dirtyObjTouch[fk]; !exists || ts.After(prev) {
				t.dirtyObjTouch[fk] = ts
			}
		}
	}
	if len(ress) > 0 {
		if t.dirtyResTouch == nil {
			t.dirtyResTouch = make(map[string]time.Time, len(ress))
		}
		for id, ts := range ress {
			if prev, exists := t.dirtyResTouch[id]; !exists || ts.After(prev) {
				t.dirtyResTouch[id] = ts
			}
		}
	}
}

// ---------------------------------------------------------------------------
// listing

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

// ---------------------------------------------------------------------------
// buckets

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

// Close stops all background goroutines (migration loop, control watcher,
// temp cleaners, and in-flight promotions) before closing the database and pools.
func (t *TieredStore) Close() error {
	t.closeOnce.Do(func() {
		t.promoMu.Lock()
		t.closed = true
		t.promoMu.Unlock()
		if t.stopCancel != nil {
			t.stopCancel()
		}
		t.bgWG.Wait()
		t.FlushTouches()

		t.mu.Lock()
		defer t.mu.Unlock()
		if t.db != nil {
			t.db.Close()
			t.db = nil
		}
		for _, p := range t.allPools() {
			p.Close()
		}
	})
	return nil
}
