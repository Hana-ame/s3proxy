package tier

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"s3proxy/internal/store"
)

const maxAdminBodyBytes = 64 << 10 // 64 KiB cap for admin UDS JSON payloads

type adminResStatus struct {
	ID          string `json:"id"`
	Pool        string `json:"pool"`
	Refs        int    `json:"refs"`
	Size        int64  `json:"size"`
	ETag        string `json:"etag"`
	LastAccess  string `json:"last_access"`
	IdleSeconds int64  `json:"idle_seconds"`
}

type adminPoolStat struct {
	Pool    string `json:"pool"`
	Objects int    `json:"objects"`
	Bytes   int64  `json:"bytes"`
}

// StartAdminUDS starts a local-only Unix Domain Socket HTTP control plane
// (0600 permissions inside a 0700 state directory).
//
// Endpoints:
//
//	GET  /status   -> live tiering status & per-pool stats (compatible with s3-admin status --json)
//	POST /pause    -> pause auto-migration immediately
//	POST /resume   -> resume auto-migration immediately
//	POST /control  -> JSON { cold_after_ms, max_hot_bytes, promote_on_access }
//	POST /migrate  -> JSON { target: "bucket/key" | "<sha256>" } (synchronous)
//	POST /promote  -> JSON { target: "bucket/key" | "<sha256>" } (synchronous)
func (t *TieredStore) StartAdminUDS(ctx context.Context, sockPath string) error {
	if sockPath == "" {
		return nil
	}
	sockDir := filepath.Dir(sockPath)
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		return fmt.Errorf("admin uds mkdir %s: %w", sockDir, err)
	}
	if err := os.Chmod(sockDir, 0o700); err != nil {
		return fmt.Errorf("admin uds chmod dir %s: %w", sockDir, err)
	}
	if _, statErr := os.Stat(sockPath); statErr == nil {
		// Probe whether an active instance is already listening before removing.
		if conn, dialErr := net.DialTimeout("unix", sockPath, 500*time.Millisecond); dialErr == nil {
			conn.Close()
			return fmt.Errorf("admin uds %s: socket already in use by active instance", sockPath)
		}
		if rmErr := os.Remove(sockPath); rmErr != nil && !os.IsNotExist(rmErr) {
			return fmt.Errorf("admin uds remove stale %s: %w", sockPath, rmErr)
		}
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return fmt.Errorf("admin uds listen %s: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		ln.Close()
		_ = os.Remove(sockPath)
		return fmt.Errorf("admin uds chmod %s: %w", sockPath, err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		now := t.now()
		t.mu.RLock()
		objCount := len(t.idx)
		bucketCount := len(t.buckets)
		poolCounts := make(map[string]int)
		poolBytes := make(map[string]int64)
		resList := make([]adminResStatus, 0, len(t.res))
		for id, row := range t.res {
			poolCounts[row.Pool]++
			poolBytes[row.Pool] += row.Size
			idleSec := int64(now.Sub(row.LastAccess).Seconds())
			resList = append(resList, adminResStatus{
				ID:          id,
				Pool:        row.Pool,
				Refs:        row.Refs,
				Size:        row.Size,
				ETag:        row.ETag,
				LastAccess:  tsString(row.LastAccess),
				IdleSeconds: idleSec,
			})
		}
		t.mu.RUnlock()

		sort.Slice(resList, func(i, j int) bool {
			if resList[i].IdleSeconds == resList[j].IdleSeconds {
				return resList[i].ID < resList[j].ID
			}
			return resList[i].IdleSeconds > resList[j].IdleSeconds
		})

		poolStats := make([]adminPoolStat, 0, len(poolCounts))
		for name, cnt := range poolCounts {
			poolStats = append(poolStats, adminPoolStat{
				Pool:    name,
				Objects: cnt,
				Bytes:   poolBytes[name],
			})
		}
		sort.Slice(poolStats, func(i, j int) bool { return poolStats[i].Pool < poolStats[j].Pool })

		autoEnabled := t.autoOn.Load()
		coldAfterMS := t.coldAfter().Milliseconds()
		maxHotBytes := t.maxHotBytes()
		promoteOnAccess := t.promoteOnAccess()

		autoStr := "0"
		if autoEnabled {
			autoStr = "1"
		}
		promoteStr := "0"
		if promoteOnAccess {
			promoteStr = "1"
		}
		knobs := []string{
			"auto_enabled=" + autoStr,
			"cold_after_ms=" + strconv.FormatInt(coldAfterMS, 10),
			"max_hot_bytes=" + strconv.FormatInt(maxHotBytes, 10),
			"promote_on_access=" + promoteStr,
		}
		sort.Strings(knobs)

		writeAdminJSON(w, http.StatusOK, map[string]any{
			"ok":                true,
			"auto_enabled":      autoEnabled,
			"cold_after_ms":     coldAfterMS,
			"max_hot_bytes":     maxHotBytes,
			"promote_on_access": promoteOnAccess,
			"buckets":           bucketCount,
			"objects":           objCount,
			"resources":         resList,
			"pools":             poolStats,
			"control":           knobs,
		})
	})

	mux.HandleFunc("/pause", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		t.ovMu.Lock()
		if err := t.persistControlKey("auto_enabled", "0"); err != nil {
			t.ovMu.Unlock()
			writeAdminJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		t.autoOn.Store(false)
		t.ovMu.Unlock()
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "auto_enabled": false})
	})

	mux.HandleFunc("/resume", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		t.ovMu.Lock()
		if err := t.persistControlKey("auto_enabled", "1"); err != nil {
			t.ovMu.Unlock()
			writeAdminJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		t.autoOn.Store(true)
		t.ovMu.Unlock()
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "auto_enabled": true})
	})

	mux.HandleFunc("/control", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)
		var body struct {
			ColdAfterMS     *int64 `json:"cold_after_ms"`
			MaxHotBytes     *int64 `json:"max_hot_bytes"`
			PromoteOnAccess *bool  `json:"promote_on_access"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeAdminJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if body.ColdAfterMS == nil && body.MaxHotBytes == nil && body.PromoteOnAccess == nil {
			writeAdminJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "no control fields provided"})
			return
		}
		if body.ColdAfterMS != nil && *body.ColdAfterMS < 0 {
			writeAdminJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "cold_after_ms must be non-negative"})
			return
		}
		if body.MaxHotBytes != nil && *body.MaxHotBytes < 0 {
			writeAdminJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "max_hot_bytes must be non-negative"})
			return
		}

		t.ovMu.Lock()
		cur := t.ov.Load()
		next := &overrides{}
		if cur != nil {
			*next = *cur
		}
		var pairs [][2]string
		if body.ColdAfterMS != nil {
			d := time.Duration(*body.ColdAfterMS) * time.Millisecond
			next.ColdAfter = &d
			pairs = append(pairs, [2]string{"cold_after_ms", strconv.FormatInt(*body.ColdAfterMS, 10)})
		}
		if body.MaxHotBytes != nil {
			v := *body.MaxHotBytes
			next.MaxHotBytes = &v
			pairs = append(pairs, [2]string{"max_hot_bytes", strconv.FormatInt(v, 10)})
		}
		if body.PromoteOnAccess != nil {
			v := *body.PromoteOnAccess
			next.PromoteOnAccess = &v
			if v {
				pairs = append(pairs, [2]string{"promote_on_access", "1"})
			} else {
				pairs = append(pairs, [2]string{"promote_on_access", "0"})
			}
		}
		if err := t.persistControlKeys(pairs); err != nil {
			t.ovMu.Unlock()
			writeAdminJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		t.ov.Store(next)
		t.ovMu.Unlock()

		writeAdminJSON(w, http.StatusOK, map[string]any{
			"ok":                true,
			"cold_after_ms":     t.coldAfter().Milliseconds(),
			"max_hot_bytes":     t.maxHotBytes(),
			"promote_on_access": t.promoteOnAccess(),
		})
	})

	handleForceOp := func(verb string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)
			var body struct {
				Target string `json:"target"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Target) == "" {
				writeAdminJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "missing target"})
				return
			}
			target := strings.TrimSpace(body.Target)
			opCtx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
			defer cancel()
			if err := t.execCommand(opCtx, verb, target); err != nil {
				status := http.StatusConflict
				if errors.Is(err, store.ErrNotFound) {
					status = http.StatusNotFound
				}
				writeAdminJSON(w, status, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "verb": verb, "target": target})
		}
	}
	mux.HandleFunc("/migrate", handleForceOp("migrate"))
	mux.HandleFunc("/promote", handleForceOp("promote"))

	t.promoMu.Lock()
	if t.closed {
		t.promoMu.Unlock()
		ln.Close()
		_ = os.Remove(sockPath)
		return fmt.Errorf("admin uds %s: store is closed", sockPath)
	}
	t.bgWG.Add(2)
	t.promoMu.Unlock()

	baseCtx := t.stopCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	udsCtx, udsCancel := context.WithCancel(baseCtx)
	stopBridge := context.AfterFunc(ctx, udsCancel)

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		defer t.bgWG.Done()
		defer stopBridge()
		defer udsCancel()
		<-udsCtx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		_ = os.Remove(sockPath)
	}()
	go func() {
		defer t.bgWG.Done()
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("tier: admin uds error: %v", err)
		}
	}()
	log.Printf("tier: admin UDS listening on %s", sockPath)
	return nil
}

func (t *TieredStore) persistControlKey(k, v string) error {
	return t.persistControlKeys([][2]string{{k, v}})
}

func (t *TieredStore) persistControlKeys(pairs [][2]string) error {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.db == nil {
		return errors.New("tier: database is closed")
	}
	tx, err := t.db.Begin()
	if err != nil {
		return fmt.Errorf("tier: persist control begin: %w", err)
	}
	defer tx.Rollback()
	for _, kv := range pairs {
		if _, err := tx.Exec(`INSERT INTO control (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, kv[0], kv[1]); err != nil {
			return fmt.Errorf("tier: persist control %s: %w", kv[0], err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("tier: persist control commit: %w", err)
	}
	return nil
}

func writeAdminJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
