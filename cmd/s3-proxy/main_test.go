package main

// Regression tests for config.validate(). Discovery backgrounds per test.

import (
	"strings"
	"testing"
	"time"
)

// validConfig returns a configuration that passes validate(); each test
// mutates exactly the field it wants to probe.
func validConfig() config {
	return config{
		Listen: "0.0.0.0:9000",
		Region: "us-east-1",
		ClientCreds: []cred{
			{AK: "ak", SK: "test-secret-key-0123456789"},
		},
		Pools: []poolConfig{
			{Name: "hot", Backend: "local", Path: "/tmp/hot"},
			{Name: "cold", Backend: "s3", Region: "auto", Bucket: "archive", AK: "ak", SK: "sk"},
		},
		Tiering: tieringConfig{
			Hot:          []string{"hot"},
			Cold:         []string{"cold"},
			ColdAfter:    duration{168 * time.Hour},
			ScanInterval: duration{time.Hour},
		},
	}
}

// TestValidateRequiresRegionForS3Pools — an s3 pool with an empty region
// used to reach the SDK verbatim: AWS tolerates it (us-east-1), but
// non-AWS providers break with a cryptic 403 on the FIRST request (R2
// needs the literal "auto" in SigV4 signatures and rejects an unrecognized
// LocationConstraint). The validator now fails at startup with a clear
// message; "auto" and any explicit region pass.
//
// Discovery background: 2026-08 review — found by reviewing the s3store
// region default; the validator required ak/sk/bucket but not region, so
// the failure surfaced as a confusing first-request 403 instead of a
// config error.
func TestValidateRequiresRegionForS3Pools(t *testing.T) {
	base := validConfig()
	if err := base.validate(); err != nil {
		t.Fatalf("valid baseline config rejected: %v", err)
	}

	cfg := base
	cfg.Pools[1].Region = ""
	err := cfg.validate()
	if err == nil {
		t.Fatal("s3 pool without region accepted, want error")
	}
	if !strings.Contains(err.Error(), "needs region") {
		t.Fatalf("error does not mention region: %v", err)
	}

	// Explicit non-"auto" regions (e.g. MinIO with us-east-1) must pass:
	// only the empty value is ambiguous.
	cfg = base
	cfg.Pools[1].Region = "us-east-1"
	if err := cfg.validate(); err != nil {
		t.Fatalf("explicit region rejected: %v", err)
	}

	// Local pools are unaffected by the region rule.
	cfg = base
	cfg.Pools = []poolConfig{{Name: "local", Backend: "local", Path: "/tmp/hot"}}
	cfg.Tiering = tieringConfig{
		Hot:          []string{"local"},
		ColdAfter:    duration{168 * time.Hour},
		ScanInterval: duration{time.Hour},
	}
	if err := cfg.validate(); err != nil {
		t.Fatalf("local-only config without region rejected: %v", err)
	}
}
