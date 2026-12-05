package main

// Command s3-proxy exposes a fully S3-compliant HTTP/HTTPS API in front of
// pluggable storage backends, with a buffer/tiering policy:
//
//   - every write lands in the "hot" pool (typically local disk)
//   - the background loop pushes objects idle for cold_after (or over the
//     hot byte quota) into one of the "cold" pools (any number of remote
//     S3-compatible backends, or additional local pools)
//   - reads of cold objects can promote them back to hot
//
// Configuration lives in a single JSON file, see example.json.

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"s3proxy/internal/api"
	"s3proxy/internal/store"
	"s3proxy/internal/store/local"
	"s3proxy/internal/store/s3store"
	"s3proxy/internal/tier"
)

type cred struct {
	AK              string   `json:"ak"`
	SK              string   `json:"sk"`
	ReadOnly        bool     `json:"read_only,omitempty"`
	AllowedPrefixes []string `json:"allowed_prefixes,omitempty"`
}

type duration struct{ time.Duration }

func (d *duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

// poolConfig declares one storage plugin instance.
type poolConfig struct {
	Name     string   `json:"name"`     // referenced by tiering.hot/cold
	Backend  string   `json:"backend"`  // "local" | "s3"
	Role     string   `json:"role"`     // "hot" | "cold" (informational; tiering below decides)
	Path     string   `json:"path"`     // local backend: data directory
	Endpoint string   `json:"endpoint"` // s3 backend: e.g. https://minio.internal:9000
	Region   string   `json:"region"`   // s3 backend
	Bucket   string   `json:"bucket"`   // s3 backend: prefix-mode bucket; empty = per-bucket mode
	AK       string   `json:"ak"`       // s3 backend
	SK       string   `json:"sk"`       // s3 backend
	Insecure bool     `json:"insecure"` // s3 backend: skip TLS verify
	Timeout  duration `json:"timeout"`  // s3 backend: per-request timeout
}

type tieringConfig struct {
	Hot             []string `json:"hot"`               // pool names receiving writes (exactly one)
	Cold            []string `json:"cold"`              // pool names drained to (zero or more)
	ColdAfter       duration `json:"cold_after"`        // idle time before an object qualifies as cold
	ScanInterval    duration `json:"scan_interval"`     // migration loop period
	MaxHotBytes     int64    `json:"max_hot_bytes"`     // 0 = unlimited buffer
	PromoteOnAccess bool     `json:"promote_on_access"` // move cold objects back to hot on read
}

type config struct {
	Listen      string        `json:"listen"`
	TLSCert     string        `json:"tls_cert"`
	TLSKey      string        `json:"tls_key"`
	Region      string        `json:"region"`
	BaseHost    string        `json:"base_host"` // optional: enables virtual-host style addressing
	StateDir    string        `json:"state_dir"` // index + multipart staging
	NoAuth      bool          `json:"no_auth,omitempty"`
	ClientCreds []cred        `json:"client_creds"`
	Pools       []poolConfig  `json:"pools"`
	Tiering     tieringConfig `json:"tiering"`

	// MaxObjectBytes caps single-object size (0 = unlimited). Objects that
	// can never migrate to a cold pool over size-capped links would sit in
	// the hot quota forever; refusing the write beats stuck resources.
	MaxObjectBytes     int64               `json:"max_object_bytes"`
	PublicReadBuckets  []string            `json:"public_read_buckets,omitempty"`
	PublicReadPrefixes []string            `json:"public_read_prefixes,omitempty"`
	Webhooks           []api.WebhookConfig `json:"webhooks,omitempty"`

	// CORSAllowedOrigins restricts which Origins get reflected back in CORS
	// responses. Empty keeps the historic permissive reflection (browser
	// presigned-URL access out of the box); set it to pin the stack to the
	// workshop's own origin. "*" restores reflection for any Origin.
	CORSAllowedOrigins []string `json:"cors_allowed_origins,omitempty"`
}

func loadConfig(path string) (config, error) {
	cfg := config{
		Listen: "0.0.0.0:9000",
		Region: "us-east-1",
		Tiering: tieringConfig{
			ColdAfter:    duration{168 * time.Hour},
			ScanInterval: duration{time.Hour},
		},
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("parse %s: %w", path, err)
	}
	if cfg.Listen == "" {
		cfg.Listen = "0.0.0.0:9000"
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	if cfg.StateDir == "" {
		cfg.StateDir = "state"
	}
	if cfg.Tiering.ScanInterval.Duration <= 0 {
		cfg.Tiering.ScanInterval.Duration = time.Hour
	}
	if envNoAuth := strings.TrimSpace(strings.ToLower(os.Getenv("S3_NO_AUTH"))); envNoAuth == "true" || envNoAuth == "1" {
		cfg.NoAuth = true
	}
	// S3_CORS_ALLOWED_ORIGINS is a comma-separated override, mirroring the
	// S3_NO_AUTH precedent: container deployments can pin CORS without
	// templating the JSON config.
	if raw := strings.TrimSpace(os.Getenv("S3_CORS_ALLOWED_ORIGINS")); raw != "" {
		origins := make([]string, 0, 4)
		for _, part := range strings.Split(raw, ",") {
			if v := strings.TrimSpace(part); v != "" {
				origins = append(origins, v)
			}
		}
		cfg.CORSAllowedOrigins = origins
	}
	return cfg, nil
}

func (c config) validate() error {
	if !c.NoAuth {
		if len(c.ClientCreds) == 0 {
			return fmt.Errorf("client_creds must contain at least one ak/sk pair (or set no_auth=true / S3_NO_AUTH=true for CI/self-test)")
		}
		seenAK := make(map[string]bool, len(c.ClientCreds))
		for i, k := range c.ClientCreds {
			if k.AK == "" || k.SK == "" {
				return fmt.Errorf("client_creds[%d]: both ak and sk are required", i)
			}
			if seenAK[k.AK] {
				return fmt.Errorf("client_creds[%d]: duplicate ak %q", i, k.AK)
			}
			seenAK[k.AK] = true
			if strings.HasPrefix(k.SK, "change-me-") {
				return fmt.Errorf("client_creds[%d] (%q): sk must not use placeholder prefix \"change-me-\"", i, k.AK)
			}
			if len(k.SK) < 16 {
				return fmt.Errorf("client_creds[%d] (%q): sk must be at least 16 characters", i, k.AK)
			}
		}
	}
	if len(c.Pools) == 0 {
		return fmt.Errorf("at least one pool is required")
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return fmt.Errorf("tls_cert and tls_key must be provided together")
	}
	seen := make(map[string]bool)
	for _, p := range c.Pools {
		if p.Name == "" {
			return fmt.Errorf("every pool needs a name")
		}
		if seen[p.Name] {
			return fmt.Errorf("duplicate pool name %q", p.Name)
		}
		seen[p.Name] = true
		switch p.Backend {
		case "local":
			if p.Path == "" {
				return fmt.Errorf("pool %q (local) needs path", p.Name)
			}
		case "s3":
			if p.AK == "" || p.SK == "" {
				return fmt.Errorf("pool %q (s3) needs ak and sk", p.Name)
			}
			// Content-addressed resources live in one fixed namespace
			// ("data" -> the configured bucket); per-bucket mode conflicts
			// with global dedup (an id would need to duplicate across
			// remotes). Require prefix mode.
			if p.Bucket == "" {
				return fmt.Errorf("pool %q (s3): bucket is required (prefix mode) — per-bucket mode is incompatible with content dedup", p.Name)
			}
			// Region feeds both SigV4 signing and the CreateBucket
			// LocationConstraint. AWS tolerates an absent region
			// (us-east-1), but non-AWS providers break in confusing ways:
			// R2 requires the literal "auto" in the signature, and a
			// wrong region surfaces as a 403 on the FIRST request, not at
			// startup. Fail here with a clear message instead (the
			// s3store.New us-east-1 default below is only a safety net
			// for programmatic users). Discovery background: 2026-08
			// review — an empty region reached the SDK verbatim and the
			// failure was a cryptic first-request 403.
			if p.Region == "" {
				return fmt.Errorf("pool %q (s3) needs region (use \"auto\" for Cloudflare R2)", p.Name)
			}
		default:
			return fmt.Errorf("pool %q: unknown backend %q (want local or s3)", p.Name, p.Backend)
		}
	}
	if len(c.Tiering.Hot) != 1 {
		return fmt.Errorf("tiering.hot must name exactly one hot pool")
	}
	// The hot pool must never double as a cold target: transfer(hot→hot)
	// re-puts an object onto itself and then deletes the source — the only
	// copy — while the index still claims the object exists (silent data
	// loss, reads 404 forever). Discovery background: 2026-08 review —
	// verified end-to-end via `s3-admin migrate` with a misconfigured
	// cold list; RunOnce hits the same path via idle/quota candidates.
	// tier.New() guards programmatic users; this check gives the operator
	// a clear startup error.
	hotName := c.Tiering.Hot[0]
	seenCold := make(map[string]bool)
	for _, name := range c.Tiering.Cold {
		if name == hotName {
			return fmt.Errorf("tiering.cold must not contain the hot pool %q", hotName)
		}
		if seenCold[name] {
			// A duplicate cold entry double-weights the round-robin
			// cursor and hides the intent; harmless alone, but it is
			// always a config mistake.
			return fmt.Errorf("duplicate pool %q in tiering.cold", name)
		}
		seenCold[name] = true
	}
	for _, name := range append(append([]string{}, c.Tiering.Hot...), c.Tiering.Cold...) {
		if !seen[name] {
			return fmt.Errorf("tiering references pool %q that is not defined", name)
		}
	}
	return nil
}

func main() {
	configPath := flag.String("config", "config.json", "path to JSON configuration file")
	flag.Parse()

	cfg, err := loadConfig(*configPath)
	if err != nil {
		log.Fatal(err)
	}
	if err := cfg.validate(); err != nil {
		log.Fatal(err)
	}

	// Build the storage plugins; the tier engine treats roles purely
	// through tiering.hot/tiering.cold entries.
	pools := make([]store.Store, 0, len(cfg.Pools))
	for _, p := range cfg.Pools {
		var st store.Store
		switch p.Backend {
		case "local":
			st, err = local.New(p.Name, p.Path)
		case "s3":
			st, err = s3store.New(p.Name, s3store.Config{
				Endpoint: p.Endpoint,
				Region:   p.Region,
				Bucket:   p.Bucket,
				AK:       p.AK,
				SK:       p.SK,
				Insecure: p.Insecure,
				Timeout:  p.Timeout.Duration,
			})
		}
		if err != nil {
			log.Fatalf("pool %q: %v", p.Name, err)
		}
		pools = append(pools, st)
		log.Printf("pool %q: %s backend ready", p.Name, p.Backend)
	}

	creds := make(map[string]string, len(cfg.ClientCreds))
	credPolicies := make(map[string]api.CredPolicy, len(cfg.ClientCreds))
	for _, k := range cfg.ClientCreds {
		if k.AK != "" && k.SK != "" {
			creds[k.AK] = k.SK
			if k.ReadOnly || len(k.AllowedPrefixes) > 0 {
				credPolicies[k.AK] = api.CredPolicy{
					ReadOnly:        k.ReadOnly,
					AllowedPrefixes: k.AllowedPrefixes,
				}
			}
		}
	}

	t, err := tier.New(pools, tier.Config{
		Hot:             cfg.Tiering.Hot[0],
		Cold:            cfg.Tiering.Cold,
		ColdAfter:       cfg.Tiering.ColdAfter.Duration,
		ScanInterval:    cfg.Tiering.ScanInterval.Duration,
		MaxHotBytes:     cfg.Tiering.MaxHotBytes,
		PromoteOnAccess: cfg.Tiering.PromoteOnAccess,
	}, filepath.Join(cfg.StateDir, "tier.db"))
	if err != nil {
		log.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go t.Run(ctx, cfg.Tiering.ScanInterval.Duration)
	if err := t.StartAdminUDS(ctx, filepath.Join(cfg.StateDir, "admin.sock")); err != nil {
		log.Printf("warning: failed to start admin UDS: %v", err)
	}

	if cfg.NoAuth {
		log.Printf("WARN: [s3-proxy] RUNNING IN EXPLICIT NO-AUTH MODE (CI/SELF-TEST ONLY)")
	}

	handler, err := api.New(t, creds, cfg.Region, cfg.BaseHost, cfg.StateDir, cfg.MaxObjectBytes)
	if err != nil {
		log.Fatal(err)
	}
	handler.SetNoAuth(cfg.NoAuth)
	handler.SetAccessConfig(api.AccessConfig{
		CredPolicies:       credPolicies,
		PublicReadBuckets:  cfg.PublicReadBuckets,
		PublicReadPrefixes: cfg.PublicReadPrefixes,
	})
	handler.SetWebhooks(cfg.Webhooks)
	handler.SetCORSAllowedOrigins(cfg.CORSAllowedOrigins)

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           handler,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       5 * time.Minute,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}
	log.Printf("s3-proxy listening on %s (region %s, hot=%v, cold=%v, cold_after=%s)",
		cfg.Listen, cfg.Region, cfg.Tiering.Hot, cfg.Tiering.Cold, cfg.Tiering.ColdAfter.Duration)

	errCh := make(chan error, 1)
	go func() {
		if cfg.TLSCert != "" {
			errCh <- srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
		} else {
			errCh <- srv.ListenAndServe()
		}
	}()

	// Graceful shutdown: drain in-flight requests, then stop the
	// migration loop and release the pools. The index is write-through,
	// so a hard kill is safe; the graceful path just lets in-flight
	// uploads finish instead of truncating them mid-body.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	select {
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
	case <-stop:
		log.Printf("shutting down (draining in-flight requests, max 30s)")
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer shutdownCancel()
		srv.Shutdown(shutdownCtx)
		handler.Close()
		cancel()
		t.Close()
		log.Printf("shutdown complete")
	}
}
