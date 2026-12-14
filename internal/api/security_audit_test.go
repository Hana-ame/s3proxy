package api

// Regression tests for 2026-12 security audit hardening in s3proxy/internal/api:
//   1. ListObjectsV2 max-keys=0 must NOT leak existence of disallowed prefixes/buckets
//   2. SigV4 CopyObject must reject unsigned x-amz-copy-source header injection
//   3. Concrete X-Amz-Content-Sha256 digest must NOT be bypassed via unsigned Content-Encoding: aws-chunked

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"

	"s3proxy/internal/tier"
)

func TestAuditListMaxKeysZeroRespectsAllowedPrefixes(t *testing.T) {
	ts, srv, _ := newTestServer(t, "hot", "cold", tier.Config{Hot: "hot", Cold: []string{"cold"}})

	// Create bucket and upload two objects: one inside allowed prefix, one outside.
	doSigned(t, http.MethodPut, ts.URL+"/bkt", nil, nil).Body.Close()
	doSigned(t, http.MethodPut, ts.URL+"/bkt/public/ok.txt", []byte("ok"), nil).Body.Close()
	doSigned(t, http.MethodPut, ts.URL+"/bkt/secret/private.txt", []byte("secret"), nil).Body.Close()

	// Restrict testAK to bkt/public/ only.
	srv.SetAccessConfig(AccessConfig{
		CredPolicies: map[string]CredPolicy{
			testAK: {AllowedPrefixes: []string{"bkt/public/"}},
		},
	})

	// Listing disallowed prefix with max-keys=0 must return 403 AccessDenied.
	resp := doSigned(t, http.MethodGet, ts.URL+"/bkt?list-type=2&prefix=secret/&max-keys=0", nil, nil)
	body := readAll(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("max-keys=0 on disallowed prefix returned %d (want 403), body=%s", resp.StatusCode, body)
	}

	// Listing allowed prefix with max-keys=0 must succeed with 200.
	okResp := doSigned(t, http.MethodGet, ts.URL+"/bkt?list-type=2&prefix=public/&max-keys=0", nil, nil)
	okBody := readAll(t, okResp)
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("max-keys=0 on allowed prefix returned %d (want 200), body=%s", okResp.StatusCode, okBody)
	}
}

func TestAuditCopyObjectRequiresSignedCopySourceHeader(t *testing.T) {
	ts, _, _ := newTestServer(t, "hot", "cold", tier.Config{Hot: "hot", Cold: []string{"cold"}})
	doSigned(t, http.MethodPut, ts.URL+"/bkt", nil, nil).Body.Close()
	doSigned(t, http.MethodPut, ts.URL+"/bkt/src.txt", []byte("confidential"), nil).Body.Close()

	// Sign a plain PUT request WITHOUT x-amz-copy-source, then inject x-amz-copy-source after signing.
	req, err := http.NewRequest(http.MethodPut, ts.URL+"/bkt/dst.txt", bytes.NewReader(nil))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Amz-Content-Sha256", unsignedPayload)
	signer := v4.NewSigner()
	if err := signer.SignHTTP(context.Background(), aws.Credentials{AccessKeyID: testAK, SecretAccessKey: testSK}, req, unsignedPayload, "s3", "us-east-1", time.Now()); err != nil {
		t.Fatal(err)
	}
	req.Header.Set("x-amz-copy-source", "/bkt/src.txt")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readAll(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unsigned x-amz-copy-source returned %d (want 403), body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(body, "SignatureDoesNotMatch") && !strings.Contains(body, "AccessDenied") {
		t.Fatalf("unexpected error body for unsigned copy-source: %s", body)
	}
}

func TestAuditConcreteSHA256NotBypassedByAWSChunkedHeader(t *testing.T) {
	ts, _, _ := newTestServer(t, "hot", "cold", tier.Config{Hot: "hot", Cold: []string{"cold"}})
	doSigned(t, http.MethodPut, ts.URL+"/bkt", nil, nil).Body.Close()

	origPayload := []byte("original signed payload")
	tamperedPayload := []byte("tampered evil payload!!")
	origHash := sha256Hex(origPayload)

	// Sign with concrete SHA-256 of origPayload, but send tamperedPayload with unsigned Content-Encoding: aws-chunked.
	req, err := http.NewRequest(http.MethodPut, ts.URL+"/bkt/check.txt", bytes.NewReader(tamperedPayload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Amz-Content-Sha256", origHash)
	signer := v4.NewSigner()
	if err := signer.SignHTTP(context.Background(), aws.Credentials{AccessKeyID: testAK, SecretAccessKey: testSK}, req, origHash, "s3", "us-east-1", time.Now()); err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Encoding", "aws-chunked")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readAll(t, resp)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("tampered concrete-SHA256 PUT with aws-chunked header returned %d (want 400), body=%s", resp.StatusCode, body)
	}
}
