package api

// Regression tests for the 2026-11 s3 upgrade: unauthenticated /healthz,
// anonymous public-read buckets/prefixes, per-credential authorization
// (read-only, allowed_prefixes), SigV4 presigned POST and object webhooks.
// Each test pins the security boundary that the feature must not cross.

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"s3proxy/internal/store"
	"s3proxy/internal/tier"
)

// ---- helpers -----------------------------------------------------------

func createBucket(t *testing.T, baseURL, bucket string) {
	t.Helper()
	resp := doSigned(t, "PUT", baseURL+"/"+bucket, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create bucket %s: %d %s", bucket, resp.StatusCode, readAll(t, resp))
	}
	resp.Body.Close()
}

func putObject(t *testing.T, baseURL, path string, body []byte, hdr map[string]string) string {
	t.Helper()
	resp := doSigned(t, "PUT", baseURL+path, body, hdr)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("put %s: %d %s", path, resp.StatusCode, readAll(t, resp))
	}
	return resp.Header.Get("ETag")
}

func anonRequest(t *testing.T, method, rawURL string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// ---- /healthz ----------------------------------------------------------

func TestUpgradeHealthzIsUnauthenticated(t *testing.T) {
	ts, _, _ := newTestServer(t, "hot", "cold", tier.Config{Hot: "hot", Cold: []string{"cold"}})

	resp := anonRequest(t, "GET", ts.URL+"/healthz")
	body := readAll(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz status = %d, want 200 (body %q)", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Fatalf("healthz content-type = %q", got)
	}
	// /healthz 现在显式上报 no_auth（S3_NO_AUTH 派生）。按字段断言而不是比对整串：
	// 既允许后续加字段，又能钉住"默认必须为 false"这条安全边界。
	var payload struct {
		OK      bool   `json:"ok"`
		Service string `json:"service"`
		NoAuth  *bool  `json:"no_auth"`
	}
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatalf("healthz body is not valid JSON: %q (%v)", body, err)
	}
	if !payload.OK || payload.Service != "s3-proxy" {
		t.Fatalf("healthz body = %q, want ok=true service=s3-proxy", body)
	}
	if payload.NoAuth == nil {
		t.Fatalf("healthz body = %q, want explicit no_auth flag", body)
	}
	if *payload.NoAuth {
		t.Fatalf("healthz body = %q, want no_auth=false by default", body)
	}
	// The probe must not leak credentials or configuration.
	if strings.Contains(body, testSK) || strings.Contains(body, "secret") {
		t.Fatalf("healthz body leaks secrets: %q", body)
	}

	head := anonRequest(t, "HEAD", ts.URL+"/healthz")
	head.Body.Close()
	if head.StatusCode != http.StatusOK {
		t.Fatalf("healthz HEAD status = %d, want 200", head.StatusCode)
	}
}

func TestUpgradeHealthzRequiresAuthForWrites(t *testing.T) {
	ts, _, _ := newTestServer(t, "hot", "cold", tier.Config{Hot: "hot", Cold: []string{"cold"}})

	// Only GET/HEAD on the exact path are the health probe; a write is not
	// a health check and must still authenticate.
	resp := anonRequest(t, "POST", ts.URL+"/healthz")
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("anonymous POST /healthz = %d, want 403", resp.StatusCode)
	}
	resp = anonRequest(t, "DELETE", ts.URL+"/healthz")
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("anonymous DELETE /healthz = %d, want 403", resp.StatusCode)
	}
}

// ---- anonymous public-read --------------------------------------------

func TestUpgradePublicReadBucket(t *testing.T) {
	ts, srv, _ := newTestServer(t, "hot", "cold", tier.Config{Hot: "hot", Cold: []string{"cold"}})
	createBucket(t, ts.URL, "pub")
	createBucket(t, ts.URL, "priv")
	putObject(t, ts.URL, "/pub/hello.txt", []byte("public bytes"), nil)
	putObject(t, ts.URL, "/priv/secret.txt", []byte("private bytes"), nil)

	srv.SetAccessConfig(AccessConfig{PublicReadBuckets: []string{"pub"}})

	resp := anonRequest(t, "GET", ts.URL+"/pub/hello.txt")
	got := readAll(t, resp)
	if resp.StatusCode != http.StatusOK || got != "public bytes" {
		t.Fatalf("anonymous GET public object: %d %q", resp.StatusCode, got)
	}

	head := anonRequest(t, "HEAD", ts.URL+"/pub/hello.txt")
	head.Body.Close()
	if head.StatusCode != http.StatusOK {
		t.Fatalf("anonymous HEAD public object: %d", head.StatusCode)
	}

	// A non-listed bucket keeps its auth requirement.
	resp = anonRequest(t, "GET", ts.URL+"/priv/secret.txt")
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("anonymous GET private object = %d, want 403", resp.StatusCode)
	}

	// Writes are never public, even on a public-read bucket.
	resp = anonRequest(t, "PUT", ts.URL+"/pub/hello.txt")
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("anonymous PUT public bucket = %d, want 403", resp.StatusCode)
	}
}

func TestUpgradePublicReadPrefixIsScoped(t *testing.T) {
	ts, srv, _ := newTestServer(t, "hot", "cold", tier.Config{Hot: "hot", Cold: []string{"cold"}})
	createBucket(t, ts.URL, "bkt")
	putObject(t, ts.URL, "/bkt/open/a.txt", []byte("open"), nil)
	putObject(t, ts.URL, "/bkt/secret/b.txt", []byte("secret"), nil)

	srv.SetAccessConfig(AccessConfig{PublicReadPrefixes: []string{"bkt/open/"}})

	resp := anonRequest(t, "GET", ts.URL+"/bkt/open/a.txt")
	got := readAll(t, resp)
	if resp.StatusCode != http.StatusOK || got != "open" {
		t.Fatalf("anonymous GET under public prefix: %d %q", resp.StatusCode, got)
	}

	resp = anonRequest(t, "GET", ts.URL+"/bkt/secret/b.txt")
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("anonymous GET outside public prefix = %d, want 403", resp.StatusCode)
	}

	// Prefix-like sibling must not match: "bkt/open/" != "bkt/openx".
	putObject(t, ts.URL, "/bkt/openx.txt", []byte("sibling"), nil)
	resp = anonRequest(t, "GET", ts.URL+"/bkt/openx.txt")
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("anonymous GET prefix sibling = %d, want 403", resp.StatusCode)
	}
}

// ---- credential policies ----------------------------------------------

func TestUpgradeCredPolicyReadOnly(t *testing.T) {
	ts, srv, _ := newTestServer(t, "hot", "cold", tier.Config{Hot: "hot", Cold: []string{"cold"}})
	createBucket(t, ts.URL, "bkt")
	putObject(t, ts.URL, "/bkt/keep.txt", []byte("keep"), nil)

	srv.SetAccessConfig(AccessConfig{CredPolicies: map[string]CredPolicy{testAK: {ReadOnly: true}}})

	resp := doSigned(t, "GET", ts.URL+"/bkt/keep.txt", nil, nil)
	got := readAll(t, resp)
	if resp.StatusCode != http.StatusOK || got != "keep" {
		t.Fatalf("read-only cred GET: %d %q", resp.StatusCode, got)
	}

	for _, tc := range []struct {
		method, path string
		body         []byte
	}{
		{"PUT", "/bkt/new.txt", []byte("nope")},
		{"DELETE", "/bkt/keep.txt", nil},
	} {
		resp := doSigned(t, tc.method, ts.URL+tc.path, tc.body, nil)
		body := readAll(t, resp)
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "AccessDenied") {
			t.Fatalf("read-only cred %s: %d %q, want 403 AccessDenied", tc.method, resp.StatusCode, body)
		}
	}
}

func TestUpgradeCredPolicyAllowedPrefixes(t *testing.T) {
	ts, srv, _ := newTestServer(t, "hot", "cold", tier.Config{Hot: "hot", Cold: []string{"cold"}})
	createBucket(t, ts.URL, "bkt")
	putObject(t, ts.URL, "/bkt/allowed/in.txt", []byte("in"), nil)
	putObject(t, ts.URL, "/bkt/other/out.txt", []byte("out"), nil)

	srv.SetAccessConfig(AccessConfig{CredPolicies: map[string]CredPolicy{
		testAK: {AllowedPrefixes: []string{"bkt/allowed/"}},
	}})

	resp := doSigned(t, "PUT", ts.URL+"/bkt/allowed/new.txt", []byte("ok"), nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT under allowed prefix = %d, want 200", resp.StatusCode)
	}

	resp = doSigned(t, "PUT", ts.URL+"/bkt/other/new.txt", []byte("no"), nil)
	body := readAll(t, resp)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "AccessDenied") {
		t.Fatalf("PUT outside allowed prefix: %d %q, want 403 AccessDenied", resp.StatusCode, body)
	}

	// Reads outside the prefix are denied too (prefix scoping is not write-only).
	resp = doSigned(t, "GET", ts.URL+"/bkt/other/out.txt", nil, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("GET outside allowed prefix = %d, want 403", resp.StatusCode)
	}
}

// ---- presigned POST ----------------------------------------------------

func postPolicy(t *testing.T, expiration time.Time, conditions []any) string {
	t.Helper()
	// The server enforces that every submitted form field is covered by a
	// policy condition. postFields() always sends these fixed fields, so admit
	// them here (empty-prefix starts-with matches any value) alongside the
	// caller's case-specific conditions.
	conditions = append([]any{
		[]any{"starts-with", "$key", ""},
		[]any{"starts-with", "$x-amz-algorithm", ""},
		[]any{"starts-with", "$x-amz-credential", ""},
		[]any{"starts-with", "$x-amz-date", ""},
		[]any{"starts-with", "$content-type", ""},
		[]any{"starts-with", "$success_action_status", ""},
	}, conditions...)
	doc, err := json.Marshal(map[string]any{
		"expiration": expiration.UTC().Format(time.RFC3339),
		"conditions": conditions,
	})
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(doc)
}

// postSigningNow returns the current UTC time used to build a fresh POST
// policy signature. The server enforces a 15-minute skew window on
// x-amz-date, so a hard-coded date would make these tests expire.
func postSigningNow() time.Time {
	return time.Now().UTC()
}

func postFields(t *testing.T, policy, sig string) [][2]string {
	t.Helper()
	now := postSigningNow()
	date := now.Format(yyyymmdd)
	return [][2]string{
		{"key", "uploads/${filename}"},
		{"x-amz-algorithm", awsAlgorithm},
		{"x-amz-credential", testAK + "/" + date + "/us-east-1/s3/aws4_request"},
		{"x-amz-date", now.Format(iso8601Basic)},
		{"policy", policy},
		{"x-amz-signature", sig},
		{"content-type", "text/plain"},
		{"success_action_status", "201"},
	}
}

func postSig(policy string) string {
	return signatureHex(testSK, postSigningNow().Format(yyyymmdd), "us-east-1", "s3", policy)
}

func buildPostBody(t *testing.T, fields [][2]string, filename string, content []byte) (string, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for _, kv := range fields {
		if err := w.WriteField(kv[0], kv[1]); err != nil {
			t.Fatal(err)
		}
	}
	fw, err := w.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return w.FormDataContentType(), &buf
}

func doPost(t *testing.T, baseURL, bucket, contentType string, body io.Reader) *http.Response {
	t.Helper()
	resp, err := http.Post(baseURL+"/"+bucket, contentType, body)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestUpgradePresignedPostHappyPath(t *testing.T) {
	ts, _, _ := newTestServer(t, "hot", "cold", tier.Config{Hot: "hot", Cold: []string{"cold"}})
	createBucket(t, ts.URL, "bkt")

	policy := postPolicy(t, time.Now().Add(10*time.Minute), []any{
		map[string]any{"bucket": "bkt"},
		[]any{"starts-with", "$key", "uploads/"},
		[]any{"content-length-range", 0, 1 << 20},
	})
	fields := postFields(t, policy, postSig(policy))
	// success_action_status=201 asks for the XML PostResponse body.
	content := []byte("presigned post bytes")
	ct, body := buildPostBody(t, fields, "hello.txt", content)

	resp := doPost(t, ts.URL, "bkt", ct, body)
	payload := readAll(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("presigned POST = %d %q, want 201", resp.StatusCode, payload)
	}
	if !strings.Contains(payload, "<PostResponse>") ||
		!strings.Contains(payload, "<Bucket>bkt</Bucket>") ||
		!strings.Contains(payload, "<Key>uploads/hello.txt</Key>") {
		t.Fatalf("PostResponse payload = %q", payload)
	}
	if resp.Header.Get("ETag") == "" {
		t.Fatalf("presigned POST response has no ETag")
	}

	// The uploaded object must be a normal, readable S3 object.
	get := doSigned(t, "GET", ts.URL+"/bkt/uploads/hello.txt", nil, nil)
	got := readAll(t, get)
	if get.StatusCode != http.StatusOK || got != string(content) {
		t.Fatalf("GET after POST: %d %q", get.StatusCode, got)
	}
	if ctype := get.Header.Get("Content-Type"); !strings.HasPrefix(ctype, "text/plain") {
		t.Fatalf("uploaded content-type = %q", ctype)
	}
}

func TestUpgradePresignedPostRejectsTamperedSignature(t *testing.T) {
	ts, _, _ := newTestServer(t, "hot", "cold", tier.Config{Hot: "hot", Cold: []string{"cold"}})
	createBucket(t, ts.URL, "bkt")

	policy := postPolicy(t, time.Now().Add(10*time.Minute), []any{
		map[string]any{"bucket": "bkt"},
	})
	sig := postSig(policy)
	flipped := []byte(sig)
	if flipped[0] == 'a' {
		flipped[0] = 'b'
	} else {
		flipped[0] = 'a'
	}
	fields := postFields(t, policy, string(flipped))
	ct, body := buildPostBody(t, fields, "evil.txt", []byte("evil"))

	resp := doPost(t, ts.URL, "bkt", ct, body)
	payload := readAll(t, resp)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(payload, "SignatureDoesNotMatch") {
		t.Fatalf("tampered POST signature: %d %q, want 403 SignatureDoesNotMatch", resp.StatusCode, payload)
	}
}

func TestUpgradePresignedPostRejectsExpiredPolicy(t *testing.T) {
	ts, _, _ := newTestServer(t, "hot", "cold", tier.Config{Hot: "hot", Cold: []string{"cold"}})
	createBucket(t, ts.URL, "bkt")

	policy := postPolicy(t, time.Now().Add(-2*time.Minute), []any{
		map[string]any{"bucket": "bkt"},
	})
	fields := postFields(t, policy, postSig(policy))
	ct, body := buildPostBody(t, fields, "late.txt", []byte("late"))

	resp := doPost(t, ts.URL, "bkt", ct, body)
	payload := readAll(t, resp)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(payload, "Policy expired") {
		t.Fatalf("expired POST policy: %d %q, want 403 Policy expired", resp.StatusCode, payload)
	}
}

func TestUpgradePresignedPostEnforcesContentLengthRange(t *testing.T) {
	ts, _, _ := newTestServer(t, "hot", "cold", tier.Config{Hot: "hot", Cold: []string{"cold"}})
	createBucket(t, ts.URL, "bkt")

	policy := postPolicy(t, time.Now().Add(10*time.Minute), []any{
		map[string]any{"bucket": "bkt"},
		[]any{"content-length-range", 0, 3},
	})
	fields := postFields(t, policy, postSig(policy))
	ct, body := buildPostBody(t, fields, "big.txt", []byte("far too many bytes"))

	resp := doPost(t, ts.URL, "bkt", ct, body)
	payload := readAll(t, resp)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(payload, "content-length-range") {
		t.Fatalf("content-length-range violation: %d %q, want 400", resp.StatusCode, payload)
	}
}

// ---- webhooks ----------------------------------------------------------

func TestUpgradeWebhookEventMatching(t *testing.T) {
	cases := []struct {
		patterns []string
		event    string
		want     bool
	}{
		{nil, "s3:ObjectCreated:Put", true},
		{[]string{"ObjectCreated:*"}, "s3:ObjectCreated:Put", true},
		{[]string{"s3:ObjectCreated:*"}, "s3:ObjectCreated:Post", true},
		{[]string{"ObjectCreated:Put"}, "s3:ObjectCreated:Put", true},
		{[]string{"ObjectRemoved:*"}, "s3:ObjectCreated:Put", false},
		{[]string{"*"}, "s3:ObjectRemoved:Delete", true},
	}
	for _, tc := range cases {
		if got := matchWebhookEvent(tc.patterns, tc.event); got != tc.want {
			t.Fatalf("matchWebhookEvent(%v, %q) = %v, want %v", tc.patterns, tc.event, got, tc.want)
		}
	}
}

func TestUpgradeWebhookDeliversObjectCreated(t *testing.T) {
	ts, srv, _ := newTestServer(t, "hot", "cold", tier.Config{Hot: "hot", Cold: []string{"cold"}})

	type delivery struct {
		header http.Header
		body   []byte
	}
	deliveries := make(chan delivery, 4)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		select {
		case deliveries <- delivery{header: r.Header.Clone(), body: b}:
		default:
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer hook.Close()

	srv.SetWebhooks([]WebhookConfig{{
		URL:             hook.URL,
		Events:          []string{"ObjectCreated:*"},
		Secret:          "hook-secret",
		AllowPrivateIPs: true,
	}})

	createBucket(t, ts.URL, "bkt")
	const content = "watched bytes"
	etag := putObject(t, ts.URL, "/bkt/watched.txt", []byte(content), nil)

	var d delivery
	select {
	case d = <-deliveries:
	case <-time.After(5 * time.Second):
		t.Fatal("no webhook delivery within 5s")
	}

	if got := d.header.Get("X-S3-Event"); got != "s3:ObjectCreated:Put" {
		t.Fatalf("X-S3-Event = %q", got)
	}
	mac := hmac.New(sha256.New, []byte("hook-secret"))
	mac.Write(d.body)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if got := d.header.Get("X-S3-Signature"); got != wantSig {
		t.Fatalf("webhook signature = %q, want %q", got, wantSig)
	}

	var payload struct {
		Records []struct {
			EventName string `json:"eventName"`
			S3        struct {
				Bucket struct {
					Name string `json:"name"`
				} `json:"bucket"`
				Object struct {
					Key  string `json:"key"`
					Size int64  `json:"size"`
					ETag string `json:"eTag"`
				} `json:"object"`
			} `json:"s3"`
		} `json:"Records"`
	}
	if err := json.Unmarshal(d.body, &payload); err != nil {
		t.Fatalf("webhook payload is not JSON: %v (%q)", err, d.body)
	}
	if len(payload.Records) != 1 {
		t.Fatalf("webhook records = %d, want 1", len(payload.Records))
	}
	rec := payload.Records[0]
	if rec.EventName != "s3:ObjectCreated:Put" {
		t.Fatalf("eventName = %q", rec.EventName)
	}
	if rec.S3.Bucket.Name != "bkt" || rec.S3.Object.Key != "watched.txt" {
		t.Fatalf("bucket/key = %q/%q", rec.S3.Bucket.Name, rec.S3.Object.Key)
	}
	if rec.S3.Object.Size != int64(len(content)) {
		t.Fatalf("object size = %d, want %d", rec.S3.Object.Size, len(content))
	}
	if got, want := rec.S3.Object.ETag, strings.Trim(etag, `"`); got != want {
		t.Fatalf("object eTag = %q, want %q", got, want)
	}
}

func TestUpgradeWebhookBlocksPrivateIPsByDefault(t *testing.T) {
	ts, srv, _ := newTestServer(t, "hot", "cold", tier.Config{Hot: "hot", Cold: []string{"cold"}})
	hit := make(chan struct{}, 1)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case hit <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer hook.Close()

	srv.SetWebhooks([]WebhookConfig{{
		URL:    hook.URL,
		Events: []string{"ObjectCreated:*"},
	}})

	createBucket(t, ts.URL, "bkt")
	putObject(t, ts.URL, "/bkt/blocked.txt", []byte("no-ssrf"), nil)

	select {
	case <-hit:
		t.Fatal("webhook unexpectedly delivered to loopback IP when AllowPrivateIPs is false")
	case <-time.After(300 * time.Millisecond):
	}
}

func TestHealthzDoesNotShadowVhostObject(t *testing.T) {
	hot := store.NewMem("hot")
	cold := store.NewMem("cold")
	tr, err := tier.New([]store.Store{hot, cold}, tier.Config{Hot: "hot", Cold: []string{"cold"}}, t.TempDir()+"/tier.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	srv, err := New(tr, testCreds(), "us-east-1", "s3.example.test", t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// 控制面这半边：Host 不属于 vhost 域时，/healthz 必须仍是 200 的健康探测。
	// 少了这条，下面那条 403 断言就算全挂也测不出「路由被整体挪走」这种回归。
	probe, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Body.Close()
	if probe.StatusCode != http.StatusOK {
		t.Fatalf("bare GET /healthz = %d, want 200 (unauthenticated probe)", probe.StatusCode)
	}

	// 数据面这半边：vhost 下名为 "healthz" 的 key 必须走对象路由。
	// 未签名 → 403，而不是被无鉴权的 /healthz 探测劫持成 200。
	req, err := http.NewRequest("GET", ts.URL+"/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "mybucket.s3.example.test"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("vhost GET /healthz without auth = %d, want 403 (must route to S3 object, not proxy /healthz); body=%s",
			resp.StatusCode, body)
	}
}
