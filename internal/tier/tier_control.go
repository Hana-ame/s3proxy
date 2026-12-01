// Package tier — external SQLite control table & sentinel watcher.
package tier

import (
	"context"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/fsnotify/fsnotify"
	"s3proxy/internal/store"
)

// pollControl consumes external control input. Two triggers, no polling:
// filesystem events on the sentinel file (the admin process touches it
// after writing control/commands rows), and a slow stat fallback for lost
// events. The fallback is a stat(2) on the sentinel path — it never reads
// the DB, so a broken producer cannot cause hot-path DB traffic.
func (t *TieredStore) pollControl(ctx context.Context) {
	// Consume once on start: rows written before this process came up
	// (a paused maintenance window must survive a restart).
	t.consumeControl(ctx)
	t.consumeCommands(ctx)

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		log.Printf("tier: sentinel watch unavailable, stat fallback only: %v", err)
		t.statFallback(ctx)
		return
	}
	defer watcher.Close()
	watcher.Add(t.sentinelPath)

	lastStat := int64(0)
	fallback := time.NewTicker(controlFallbackInterval)
	defer fallback.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-watcher.Events:
			if !ok {
				return
			}
			// Any event on the sentinel (create/write/chmod) means: an
			// admin wrote rows. Consume; repeated events just re-consume
			// (commands rows are deleted after execution, so this is
			// idempotent and cheap: zero rows = zero work).
			if ev.Name == t.sentinelPath {
				t.consumeControl(ctx)
				t.consumeCommands(ctx)
				lastStat = t.sentinelMtime()
			}
		case ev, ok := <-watcher.Errors:
			if !ok {
				return
			}
			// ev is the fs error; the out-of-scope `err` (from
			// NewWatcher) would print nil here. Discovery background:
			// code review — the log line referenced the wrong variable.
			log.Printf("tier: sentinel watch: %v", ev)
		case <-fallback.C:
			// stat-only safety net; catches touches the watcher missed.
			if m := t.sentinelMtime(); m != 0 && m != lastStat {
				t.consumeControl(ctx)
				t.consumeCommands(ctx)
				lastStat = m
			}
		}
	}
}

func (t *TieredStore) statFallback(ctx context.Context) {
	lastStat := int64(0)
	ticker := time.NewTicker(controlFallbackInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if m := t.sentinelMtime(); m != 0 && m != lastStat {
				t.consumeControl(ctx)
				t.consumeCommands(ctx)
				lastStat = m
			}
		}
	}
}

// sentinelMtime returns the sentinel file mtime in nanoseconds (0 when
// absent); a change is the "admin wrote rows" signal.
func (t *TieredStore) sentinelMtime() int64 {
	st, err := os.Stat(t.sentinelPath)
	if err != nil {
		return 0
	}
	return st.ModTime().UnixNano()
}

// controlFallbackInterval backs up the fs event path; stat-only, never a DB
// read.
const controlFallbackInterval = time.Minute

// tmpCleanupAge is how long a hot-pool staging key must sit untouched
// before the cleanup sweep removes it (local: file mtime, s3store:
// LastModified). Kept far above any realistic single-upload duration and
// well below the "leftovers accumulate" timescale: an interrupted PUT's
// staging key disappears within a day, a still-running multi-hour upload
// keeps its mtime fresh and survives. Discovery background: the sweep
// used to pass the scan interval, which could be minutes — every upload
// slower than that had its staging file deleted mid-stream (2026-08
// review).
const tmpCleanupAge = 24 * time.Hour

// consumeControl applies the control table to the running policy. The
// full table is re-read and a fresh overrides struct is published on every
// poll: DELETing a control row therefore reverts that knob to the config
// value immediately (fresh struct = nil fields = use Config).
func (t *TieredStore) consumeControl(ctx context.Context) {
	t.ovMu.Lock()
	defer t.ovMu.Unlock()
	rows, err := t.db.QueryContext(ctx, `SELECT k, v FROM control`)
	if err != nil {
		log.Printf("tier: control read: %v", err)
		// Fail-safe: the control state is UNKNOWN, so background
		// migration must not keep running on a latched "enabled" — an
		// admin pause must hold even across a transient read failure
		// (it would otherwise move data inside its maintenance
		// window). Migration stays paused until the next successful
		// read re-applies the rows. Discovery background: 2026-08
		// review — a failed read left autoOn at its stale value.
		t.autoOn.Store(false)
		return
	}
	defer rows.Close()
	ov := &overrides{}
	// autoEnabledSeen tracks whether the table carries an auto_enabled
	// row: unlike the three overrides (whose absence means "use Config"
	// via the fresh struct), t.autoOn is a latch, so an absent row must
	// mean the config default (enabled) — otherwise `pause` followed by
	// `DELETE FROM control WHERE k='auto_enabled'` would stay paused
	// forever, contradicting the "delete reverts to default" contract.
	// Discovery background: found in the 2026-08 review.
	autoEnabledSeen := false
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			log.Printf("tier: control read: %v", err)
			t.autoOn.Store(false) // same fail-safe as above
			return
		}
		switch k {
		case "auto_enabled":
			t.autoOn.Store(v == "1")
			autoEnabledSeen = true
		case "cold_after_ms":
			if ms, err := strconv.ParseInt(v, 10, 64); err == nil {
				d := time.Duration(ms) * time.Millisecond
				ov.ColdAfter = &d
			} else {
				log.Printf("tier: control cold_after_ms=%q: %v", v, err)
			}
		case "max_hot_bytes":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				ov.MaxHotBytes = &n
			} else {
				log.Printf("tier: control max_hot_bytes=%q: %v", v, err)
			}
		case "promote_on_access":
			b := v == "1"
			ov.PromoteOnAccess = &b
		default:
			log.Printf("tier: control: unknown key %q (ignored)", k)
		}
	}
	if err := rows.Err(); err != nil {
		log.Printf("tier: control read: %v", err)
		t.autoOn.Store(false) // same fail-safe as above
		return
	}
	if !autoEnabledSeen {
		t.autoOn.Store(true)
	}
	t.ov.Store(ov)
}

// consumeCommands drains the commands queue, executing each verb exactly
// once. Commands are deleted after execution (success or failure — the log
// preserves the outcome; a failed command is not retried to avoid hanging
// the queue on a persistent error).
func (t *TieredStore) consumeCommands(ctx context.Context) {
	rows, err := t.db.QueryContext(ctx, `SELECT seq, verb, arg FROM commands ORDER BY seq`)
	if err != nil {
		log.Printf("tier: commands read: %v", err)
		return
	}
	var cmds []struct {
		seq  int64
		verb string
		arg  string
	}
	for rows.Next() {
		var c struct {
			seq  int64
			verb string
			arg  string
		}
		if err := rows.Scan(&c.seq, &c.verb, &c.arg); err != nil {
			rows.Close()
			log.Printf("tier: commands read: %v", err)
			return
		}
		cmds = append(cmds, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		log.Printf("tier: commands read: %v", err)
		return
	}
	for _, c := range cmds {
		if err := t.execCommand(ctx, c.verb, c.arg); err != nil {
			log.Printf("tier: command %d (%s %q): %v", c.seq, c.verb, c.arg, err)
		}
		if _, err := t.db.ExecContext(ctx, `DELETE FROM commands WHERE seq = ?`, c.seq); err != nil {
			log.Printf("tier: cleanup command %d: %v", c.seq, err)
		}
	}
}

// execCommand runs one admin verb. arg is either "bucket/key" (name layer)
// or a bare content id (64 hex chars).
func (t *TieredStore) execCommand(ctx context.Context, verb, arg string) error {
	id, err := t.resolveCommandID(arg)
	if err != nil {
		return err
	}
	switch verb {
	case "migrate":
		t.mu.RLock()
		r, ok := t.res[id]
		curPool := ""
		if ok {
			curPool = r.Pool
		}
		t.mu.RUnlock()
		if !ok {
			return store.ErrNotFound
		}
		if curPool != t.cfg.Hot {
			return fmt.Errorf("resource already in cold pool %q", curPool)
		}
		target := t.nextCold()
		if target == nil {
			return fmt.Errorf("no cold pool configured")
		}
		// transfer re-checks placement under the content lock, so a
		// concurrent auto-move yields a clean error instead of corruption.
		return t.transfer(ctx, id, t.hot(), target)
	case "promote":
		t.mu.RLock()
		r, ok := t.res[id]
		curPool := ""
		if ok {
			curPool = r.Pool
		}
		t.mu.RUnlock()
		if !ok {
			return store.ErrNotFound
		}
		if curPool == t.cfg.Hot {
			return fmt.Errorf("resource already in hot pool")
		}
		from, ok := t.pools[curPool]
		if !ok {
			return fmt.Errorf("pool %q no longer configured", curPool)
		}
		return t.transfer(ctx, id, from, t.hot())
	default:
		return fmt.Errorf("unknown verb %q", verb)
	}
}

// resolveCommandID accepts "bucket/key" (looked up in the name layer) or a
// bare content id (trusted as-is; wrong ids fail later in transfer).
func (t *TieredStore) resolveCommandID(arg string) (string, error) {
	if strings.Contains(arg, "/") {
		t.mu.RLock()
		defer t.mu.RUnlock()
		if o, ok := t.idx[arg]; ok {
			return o.ID, nil
		}
		return "", fmt.Errorf("key %q: %w", arg, store.ErrNotFound)
	}
	return arg, nil
}

// runOnceTimeout bounds a single migration pass. Discovery background:
// code review — RunOnce used context.Background() everywhere, so a stuck
// cold pool (each request can take up to the configured per-request
// timeout) froze the migration loop for arbitrarily long; subsequent
// ticks queue behind it. The bound makes a slow pass give up early and
// resume next tick; in-flight transfers of the pass get cancelled.
const runOnceTimeout = 10 * time.Minute
