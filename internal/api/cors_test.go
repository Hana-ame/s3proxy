package api

// CORS policy: reflection is permissive by default (backward compatibility for
// browsers hitting presigned URLs directly) and pinned to an explicit origin
// list once SetCORSAllowedOrigins is configured. The wildcard in
// Access-Control-Allow-Headers used to include "x-amz-meta-*", which is not
// valid for Fetch preflight matching — metadata headers must be echoed back
// individually.

import (
	"net/http"
	"strings"
	"testing"

	"s3proxy/internal/tier"
)

func newCORSTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	ts, srv, _ := newTestServer(t, "hot", "cold", tier.Config{Hot: "hot", Cold: []string{"cold"}})
	srv.SetNoAuth(true)
	return srv, ts.URL
}

func getWithOrigin(t *testing.T, base, origin string, extra map[string]string) *http.Response {
	t.Helper()
	// "/" (service root -> ListBuckets) rather than /healthz: the health probe
	// returns before applyCORSHeaders runs.
	req, err := http.NewRequest(http.MethodGet, base+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { res.Body.Close() })
	return res
}

func TestCORSReflectsAnyOriginWhenUnconfigured(t *testing.T) {
	_, base := newCORSTestServer(t)

	res := getWithOrigin(t, base, "https://evil.example", nil)
	if got := res.Header.Get("Access-Control-Allow-Origin"); got != "https://evil.example" {
		t.Fatalf("empty allowlist must keep permissive reflection, got %q", got)
	}
}

func TestCORSAllowlistRejectsForeignOrigin(t *testing.T) {
	srv, base := newCORSTestServer(t)
	srv.SetCORSAllowedOrigins([]string{" https://atlas.example.com ", ""})

	res := getWithOrigin(t, base, "https://atlas.example.com", nil)
	if got := res.Header.Get("Access-Control-Allow-Origin"); got != "https://atlas.example.com" {
		t.Fatalf("allowlisted origin must be reflected, got %q", got)
	}

	foreign := getWithOrigin(t, base, "https://evil.example", nil)
	if got := foreign.Header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("origin outside the allowlist must not be reflected, got %q", got)
	}

	// No Origin header at all: allowed origin is blank, so nothing is echoed.
	none := getWithOrigin(t, base, "", nil)
	if got := none.Header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("missing Origin must not produce an allow-origin header, got %q", got)
	}
}

func TestCORSAllowlistWildcard(t *testing.T) {
	srv, base := newCORSTestServer(t)
	srv.SetCORSAllowedOrigins([]string{"*"})

	res := getWithOrigin(t, base, "https://anything.example", nil)
	if got := res.Header.Get("Access-Control-Allow-Origin"); got != "https://anything.example" {
		t.Fatalf("\"*\" must restore reflection, got %q", got)
	}
}

func TestCORSPreflightEchoesRequestedMetadataHeaders(t *testing.T) {
	_, base := newCORSTestServer(t)

	req, err := http.NewRequest(http.MethodOptions, base+"/hot/bkt/key", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", "https://atlas.example.com")
	req.Header.Set("Access-Control-Request-Method", "PUT")
	req.Header.Set(
		"Access-Control-Request-Headers",
		"content-type,x-amz-meta-owner,x-amz-meta-trace-id,authorization",
	)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()

	allow := res.Header.Get("Access-Control-Allow-Headers")
	if strings.Contains(allow, "x-amz-meta-*") {
		t.Fatalf("prefix wildcard is invalid for Fetch preflight, got %q", allow)
	}
	for _, want := range []string{"Content-Type", "Authorization", "x-amz-meta-owner", "x-amz-meta-trace-id"} {
		if !strings.Contains(strings.ToLower(allow), strings.ToLower(want)) {
			t.Fatalf("expected %q in Access-Control-Allow-Headers, got %q", want, allow)
		}
	}
	// Headers that were not requested must not be invented.
	if strings.Contains(strings.ToLower(allow), "x-amz-meta-unrequested") {
		t.Fatalf("unexpected header echoed: %q", allow)
	}
}
