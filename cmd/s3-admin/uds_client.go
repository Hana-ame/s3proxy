package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

func udsSocketPathForDB(dbPath string) string {
	return filepath.Join(filepath.Dir(dbPath), "admin.sock")
}

func udsAvailable(sockPath string) bool {
	fi, err := os.Stat(sockPath)
	return err == nil && (fi.Mode()&os.ModeSocket != 0)
}

func isUDSOfflineError(err error) bool {
	return errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, syscall.ENOENT) ||
		errors.Is(err, syscall.ECONNREFUSED)
}

func callAdminUDS(sockPath, method, endpoint string, body any) ([]byte, int, error) {
	client := &http.Client{
		Timeout: 10 * time.Minute,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://unix"+endpoint, reader)
	if err != nil {
		return nil, 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return data, resp.StatusCode, nil
}

type udsPoolStat struct {
	Pool    string `json:"pool"`
	Objects int    `json:"objects"`
	Bytes   int64  `json:"bytes"`
}

type udsStatusPayload struct {
	Resources []resStatus   `json:"resources"`
	Pools     []udsPoolStat `json:"pools"`
	Control   []string      `json:"control"`
}

// tryHandleViaUDS dispatches ALL live admin commands (status, pause, resume,
// set, migrate, promote) over admin.sock when s3-proxy is running.
// Automatically falls back to SQLite with a notice when admin.sock is absent
// or stale (ENOENT / ECONNREFUSED).
func tryHandleViaUDS(dbPath, cmd string, rest []string) bool {
	sock := udsSocketPathForDB(dbPath)
	if !udsAvailable(sock) {
		return false
	}
	switch cmd {
	case "status":
		fs := flag.NewFlagSet("status", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(rest)
		data, code, err := callAdminUDS(sock, http.MethodGet, "/status", nil)
		if err != nil {
			if isUDSOfflineError(err) {
				fmt.Fprintf(os.Stderr, "s3-admin: UDS %s unavailable (%v), falling back to SQLite\n", sock, err)
				return false
			}
			fatal(fmt.Errorf("uds status: %w", err))
		}
		if code >= 400 {
			fatal(fmt.Errorf("uds status (%d): %s", code, string(data)))
		}
		var st udsStatusPayload
		if err := json.Unmarshal(data, &st); err != nil {
			fmt.Println(string(data))
			return true
		}
		if *asJSON {
			b, err := json.MarshalIndent(st, "", "  ")
			if err != nil {
				fatal(err)
			}
			fmt.Println(string(b))
			return true
		}
		for _, p := range st.Pools {
			fmt.Printf("pool %-12s %8d objects %15d bytes\n", p.Pool, p.Objects, p.Bytes)
		}
		if len(st.Pools) == 0 {
			fmt.Println("(no resources)")
		}
		for _, k := range st.Control {
			fmt.Printf("control %s\n", k)
		}
		for _, r := range st.Resources {
			fmt.Printf("%-12s refs=%-3d size=%-10d idle=%8ds %s\n",
				r.Pool, r.Refs, r.Size, r.IdleSeconds, r.ID)
		}
		return true

	case "set":
		fs := flag.NewFlagSet("set", flag.ExitOnError)
		coldAfter := fs.String("cold-after", "", "idle threshold, e.g. 30m/1h")
		maxHot := fs.String("max-hot-bytes", "", "hot buffer quota, e.g. 10GiB/500MB")
		promote := fs.String("promote", "", "promote cold reads back to hot: 0|1")
		_ = fs.Parse(rest)
		payload := make(map[string]any)
		if *coldAfter != "" {
			d, err := time.ParseDuration(*coldAfter)
			if err != nil {
				fatal(fmt.Errorf("cold-after: %w", err))
			}
			if d < 0 {
				fatal(fmt.Errorf("cold-after: negative value not allowed"))
			}
			payload["cold_after_ms"] = d.Milliseconds()
		}
		if *maxHot != "" {
			n, err := parseBytes(*maxHot)
			if err != nil {
				fatal(err)
			}
			payload["max_hot_bytes"] = n
		}
		if *promote != "" {
			if *promote != "0" && *promote != "1" {
				fatal(fmt.Errorf("promote must be 0 or 1"))
			}
			payload["promote_on_access"] = (*promote == "1")
		}
		if len(payload) == 0 {
			fatal(fmt.Errorf("set needs at least one of --cold-after/--max-hot-bytes/--promote"))
		}
		data, code, err := callAdminUDS(sock, http.MethodPost, "/control", payload)
		if err != nil {
			if isUDSOfflineError(err) {
				fmt.Fprintf(os.Stderr, "s3-admin: UDS %s unavailable (%v), falling back to SQLite\n", sock, err)
				return false
			}
			fatal(fmt.Errorf("uds set: %w", err))
		}
		if code >= 400 {
			fatal(fmt.Errorf("uds set (%d): %s", code, string(data)))
		}
		fmt.Printf("control updated (via UDS): %s", string(data))
		return true

	case "pause", "resume":
		data, code, err := callAdminUDS(sock, http.MethodPost, "/"+cmd, nil)
		if err != nil {
			if isUDSOfflineError(err) {
				fmt.Fprintf(os.Stderr, "s3-admin: UDS %s unavailable (%v), falling back to SQLite\n", sock, err)
				return false
			}
			fatal(fmt.Errorf("uds %s: %w", cmd, err))
		}
		if code >= 400 {
			fatal(fmt.Errorf("uds %s (%d): %s", cmd, code, string(data)))
		}
		fmt.Printf("auto migration %sd (via UDS)\n", cmd)
		return true

	case "migrate", "promote":
		if len(rest) != 1 {
			fatal(fmt.Errorf("%s needs exactly one target: <bucket/key> or <content-id>", cmd))
		}
		data, code, err := callAdminUDS(sock, http.MethodPost, "/"+cmd, map[string]string{"target": rest[0]})
		if err != nil {
			if isUDSOfflineError(err) {
				fmt.Fprintf(os.Stderr, "s3-admin: UDS %s unavailable (%v), falling back to SQLite\n", sock, err)
				return false
			}
			fatal(fmt.Errorf("uds %s: %w", cmd, err))
		}
		if code >= 400 {
			fatal(fmt.Errorf("uds %s (%d): %s", cmd, code, string(data)))
		}
		fmt.Printf("%s %s completed (via UDS)\n", cmd, rest[0])
		return true
	}
	return false
}
