package tier

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"s3proxy/internal/store"
	"strings"
	"time"
)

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

// commitObjectTxLocked executes resource, object, and optional bucket upserts
// atomically inside a single SQLite transaction. Callers hold t.mu.
func (t *TieredStore) commitObjectTxLocked(
	resID string,
	res *resRow,
	fk string,
	o *objRow,
	bucket string,
	bucketCreated time.Time,
	createBucket bool,
) error {
	tx, err := t.db.Begin()
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if res != nil {
		if _, err := tx.Stmt(t.upRes).Exec(resID, res.Pool, res.Refs, res.Size, res.ETag, tsString(res.LastModified), tsString(res.LastAccess)); err != nil {
			return err
		}
	}
	meta := ""
	if len(o.Metadata) > 0 {
		if b, err := json.Marshal(o.Metadata); err == nil {
			meta = string(b)
		}
	}
	if _, err := tx.Stmt(t.upObj).Exec(fk, o.ID, o.ContentType, o.StorageClass, meta, tsString(o.LastModified), tsString(o.LastAccess)); err != nil {
		return err
	}
	if createBucket {
		if _, err := tx.Stmt(t.upBucket).Exec(bucket, tsString(bucketCreated)); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	committed = true
	return nil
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
