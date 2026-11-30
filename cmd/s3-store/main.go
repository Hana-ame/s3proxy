// Command s3-store runs a local filesystem storage pool as a standalone
// S3-compatible HTTP endpoint. Mostly used as the development backfill for
// the s3 proxy: the proxy's "local" pool plugin embeds the same code
// in-process, and this binary is what you run when the pool lives on
// another machine.
package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"s3proxy/internal/store/local"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:9002", "listen address")
	data := flag.String("data", "data", "data directory")
	authToken := flag.String("auth-token", os.Getenv("S3_STORE_AUTH_TOKEN"), "optional bearer token for HTTP authentication (or set S3_STORE_AUTH_TOKEN)")
	flag.Parse()

	if err := os.MkdirAll(*data, 0o755); err != nil {
		log.Fatalf("cannot create data dir: %v", err)
	}
	s, err := local.New("local", *data)
	if err != nil {
		log.Fatalf("cannot open store: %v", err)
	}

	// NO temp-file sweep here, deliberately: RemoveStaleTemps matches the
	// TIER's staging shapes only ("tmp/<hex>", root-level "<id>.tmp" — see
	// local.RemoveStaleTemps), and this standalone server never creates
	// them: every upload lands under "<bucket>/<key>.tmp" while streaming.
	// An interrupted PUT leaves that behind, but a completed user object
	// whose key ends in ".tmp" is byte-for-byte indistinguishable, so any
	// sweep that catches the leftover ALSO deletes the real object after
	// 24h of no writes (the old store-wide ".tmp" sweep did exactly that;
	// discovered 2026-08 review). The tier embedding this store DOES sweep
	// (its staging is always in the reserved "tmp/" namespace); standalone
	// leftovers need manual cleanup — documented in README "已知限制".
	srv := &http.Server{
		Addr:              *listen,
		Handler:           local.NewHTTPHandlerWithAuth(s, *authToken),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       5 * time.Minute,
	}
	log.Printf("s3-store listening on %s, data dir %s", *listen, *data)

	// Graceful shutdown: a SIGTERM/SIGINT drains in-flight transfers
	// instead of truncating a PUT mid-body (the pool files are
	// temp-file + rename, so a hard kill is safe, just less polite).
	stop := make(chan os.Signal, 2)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		// A second signal while draining forces immediate exit: the 30s
		// window is a courtesy, not a contract (e.g. systemd's
		// StopTimeout is longer than ours, but an operator may not want
		// to wait for a stuck client).
		go func() { <-stop; os.Exit(1) }()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("shutdown: %v", err)
		}
	}()
	// ErrServerClosed is the normal result of the graceful path above;
	// anything else is a real listen/serve failure.
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
