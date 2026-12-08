package api

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"s3proxy/internal/store"
	"s3proxy/internal/tier"
)

func TestMultipartFaultCompleteWithMissingPartPreservesUploadState(t *testing.T) {
	ts, _, _ := newTestServer(t, "hot", "cold", tier.Config{Hot: "hot", Cold: []string{"cold"}})
	doSigned(t, http.MethodPut, ts.URL+"/bkt", nil, nil).Body.Close()

	// 1. Initiate multipart upload
	initReq := signedRequest(t, http.MethodPost, ts.URL+"/bkt/mp-fault.bin?uploads", nil, nil)
	initResp, err := http.DefaultClient.Do(initReq)
	if err != nil {
		t.Fatal(err)
	}
	defer initResp.Body.Close()
	if initResp.StatusCode != http.StatusOK {
		t.Fatalf("initiate status=%d", initResp.StatusCode)
	}
	var initOut initiateResult
	if err := xml.NewDecoder(initResp.Body).Decode(&initOut); err != nil {
		t.Fatal(err)
	}

	// 2. Upload part 1
	part1 := bytes.Repeat([]byte("A"), 1024)
	p1Req := signedRequest(t, http.MethodPut, fmt.Sprintf("%s/bkt/mp-fault.bin?partNumber=1&uploadId=%s", ts.URL, initOut.UploadID), part1, nil)
	p1Resp, err := http.DefaultClient.Do(p1Req)
	if err != nil {
		t.Fatal(err)
	}
	p1Resp.Body.Close()
	if p1Resp.StatusCode != http.StatusOK {
		t.Fatalf("part1 status=%d", p1Resp.StatusCode)
	}
	etag1 := p1Resp.Header.Get("ETag")

	// 3. Fault: attempt Complete referencing missing part 2
	badComplete := fmt.Sprintf(
		`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part><Part><PartNumber>2</PartNumber><ETag>"deadbeef"</ETag></Part></CompleteMultipartUpload>`,
		etag1,
	)
	badReq := signedRequest(t, http.MethodPost, fmt.Sprintf("%s/bkt/mp-fault.bin?uploadId=%s", ts.URL, initOut.UploadID), []byte(badComplete), nil)
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 InvalidPart for missing part 2, got %d", badResp.StatusCode)
	}

	// 4. Upload part 2 and retry Complete — must succeed without losing part 1
	part2 := bytes.Repeat([]byte("B"), 512)
	p2Req := signedRequest(t, http.MethodPut, fmt.Sprintf("%s/bkt/mp-fault.bin?partNumber=2&uploadId=%s", ts.URL, initOut.UploadID), part2, nil)
	p2Resp, err := http.DefaultClient.Do(p2Req)
	if err != nil {
		t.Fatal(err)
	}
	p2Resp.Body.Close()
	if p2Resp.StatusCode != http.StatusOK {
		t.Fatalf("part2 status=%d", p2Resp.StatusCode)
	}
	etag2 := p2Resp.Header.Get("ETag")

	okComplete := fmt.Sprintf(
		`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part><Part><PartNumber>2</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>`,
		etag1, etag2,
	)
	okReq := signedRequest(t, http.MethodPost, fmt.Sprintf("%s/bkt/mp-fault.bin?uploadId=%s", ts.URL, initOut.UploadID), []byte(okComplete), nil)
	okResp, err := http.DefaultClient.Do(okReq)
	if err != nil {
		t.Fatal(err)
	}
	okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("retry complete status=%d", okResp.StatusCode)
	}

	// 5. Verify final object bytes
	getReq := signedRequest(t, http.MethodGet, ts.URL+"/bkt/mp-fault.bin", nil, nil)
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	defer getResp.Body.Close()
	got, _ := io.ReadAll(getResp.Body)
	want := append(append([]byte{}, part1...), part2...)
	if !bytes.Equal(got, want) {
		t.Fatalf("assembled payload mismatch: got %d bytes, want %d bytes", len(got), len(want))
	}
}

func TestMultipartFaultCrashRestartRecoversStagedParts(t *testing.T) {
	hot := store.NewMem("hot")
	cold := store.NewMem("cold")
	stateDir := t.TempDir()
	tr, err := tier.New([]store.Store{hot, cold}, tier.Config{Hot: "hot", Cold: []string{"cold"}}, t.TempDir()+"/tier.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })

	// Server instance 1: initiate upload and stage part 1, then "crash" (close server).
	srv1, err := New(tr, testCreds(), "us-east-1", "", stateDir, 0)
	if err != nil {
		t.Fatal(err)
	}
	ts1 := httptest.NewServer(srv1)
	doSigned(t, http.MethodPut, ts1.URL+"/bkt", nil, nil).Body.Close()

	initReq := signedRequest(t, http.MethodPost, ts1.URL+"/bkt/crash-mp.bin?uploads", nil, nil)
	initResp, err := http.DefaultClient.Do(initReq)
	if err != nil {
		t.Fatal(err)
	}
	var initOut initiateResult
	_ = xml.NewDecoder(initResp.Body).Decode(&initOut)
	initResp.Body.Close()

	part1 := bytes.Repeat([]byte("X"), 768)
	p1Req := signedRequest(t, http.MethodPut, fmt.Sprintf("%s/bkt/crash-mp.bin?partNumber=1&uploadId=%s", ts1.URL, initOut.UploadID), part1, nil)
	p1Resp, err := http.DefaultClient.Do(p1Req)
	if err != nil {
		t.Fatal(err)
	}
	etag1 := p1Resp.Header.Get("ETag")
	p1Resp.Body.Close()
	ts1.Close()

	// Server instance 2 over the same stateDir: upload part 2 and complete.
	srv2, err := New(tr, testCreds(), "us-east-1", "", stateDir, 0)
	if err != nil {
		t.Fatal(err)
	}
	ts2 := httptest.NewServer(srv2)
	defer ts2.Close()

	part2 := bytes.Repeat([]byte("Y"), 256)
	p2Req := signedRequest(t, http.MethodPut, fmt.Sprintf("%s/bkt/crash-mp.bin?partNumber=2&uploadId=%s", ts2.URL, initOut.UploadID), part2, nil)
	p2Resp, err := http.DefaultClient.Do(p2Req)
	if err != nil {
		t.Fatal(err)
	}
	etag2 := p2Resp.Header.Get("ETag")
	p2Resp.Body.Close()

	completeXML := fmt.Sprintf(
		`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part><Part><PartNumber>2</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>`,
		etag1, etag2,
	)
	cReq := signedRequest(t, http.MethodPost, fmt.Sprintf("%s/bkt/crash-mp.bin?uploadId=%s", ts2.URL, initOut.UploadID), []byte(completeXML), nil)
	cResp, err := http.DefaultClient.Do(cReq)
	if err != nil {
		t.Fatal(err)
	}
	cResp.Body.Close()
	if cResp.StatusCode != http.StatusOK {
		t.Fatalf("complete after restart failed with status=%d", cResp.StatusCode)
	}

	gReq := signedRequest(t, http.MethodGet, ts2.URL+"/bkt/crash-mp.bin", nil, nil)
	gResp, err := http.DefaultClient.Do(gReq)
	if err != nil {
		t.Fatal(err)
	}
	defer gResp.Body.Close()
	got, _ := io.ReadAll(gResp.Body)
	want := append(append([]byte{}, part1...), part2...)
	if !bytes.Equal(got, want) {
		t.Fatalf("recovered payload mismatch: got %d bytes want %d bytes", len(got), len(want))
	}
}
