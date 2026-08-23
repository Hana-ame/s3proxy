package api

// Tests for the max_object_bytes upload cap.
//
// 发现背景:2026-08 部署形态为"VPS 热缓存 + CF 隧道后的 WSL 冷池",任何
// 入库字节最终都要经 Cloudflare 橙云隧道(单请求 100MB 硬上限)迁往冷池。
// 超限对象会永远卡在热池:迁不出去、又占着 max_hot_bytes 配额把真正该缓
// 存的数据挤出去。因此 API 层在三个位置拒绝超大上传——PUT(已知长度提前
// 拒、未知长度流中拒)、UploadPart(分片粒度)、Complete(拼装总量,防止
// N 个合法分片拼出非法对象)。CopyObject 刻意不受限:零字节映射插入不产
// 生新字节,源资源若已超限它本来就已存在。

import (
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"

	"s3proxy/internal/store"
	"s3proxy/internal/tier"
)

const testCap = 16 // tiny cap so tests stay byte-sized

func newCappedServer(t *testing.T) *httptest.Server {
	t.Helper()
	hot := store.NewMem("hot")
	tr, err := tier.New([]store.Store{hot}, tier.Config{Hot: "hot"}, t.TempDir()+"/objects.json")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	srv, err := New(tr, testCreds(), "us-east-1", "", t.TempDir(), testCap)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	doSigned(t, http.MethodPut, ts.URL+"/bkt", nil, nil).Body.Close()
	return ts
}

// oversizeBody is bigger than the cap; undersizeBody is exactly at it.
var (
	oversizeBody  = bytes.Repeat([]byte("x"), testCap+1)
	exactSizeBody = bytes.Repeat([]byte("x"), testCap)
)

func TestPutRejectsOversizeKnownLength(t *testing.T) {
	ts := newCappedServer(t)
	resp := doSigned(t, http.MethodPut, ts.URL+"/bkt/big.bin", oversizeBody, nil)
	defer resp.Body.Close()
	if resp.StatusCode != 400 || !strings.Contains(readAll(t, resp), "EntityTooLarge") {
		t.Fatalf("status=%d want 400 EntityTooLarge", resp.StatusCode)
	}
	h := doSigned(t, http.MethodHead, ts.URL+"/bkt/big.bin", nil, nil)
	defer h.Body.Close()
	if h.StatusCode != 404 {
		t.Fatalf("rejected object must not exist: %d", h.StatusCode)
	}
}

// TestPutAcceptsExactCap pins the off-by-one direction: an object of
// exactly max_object_bytes is legal (limitErrReader allows max+1 through so
// the over-cap case can be DETECTED rather than truncated).
func TestPutAcceptsExactCap(t *testing.T) {
	ts := newCappedServer(t)
	resp := doSigned(t, http.MethodPut, ts.URL+"/bkt/exact.bin", exactSizeBody, nil)
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("exact-cap upload rejected: %d (%s)", resp.StatusCode, readAll(t, resp))
	}
	g := doSigned(t, http.MethodGet, ts.URL+"/bkt/exact.bin", nil, nil)
	defer g.Body.Close()
	got, _ := io.ReadAll(g.Body)
	if !bytes.Equal(got, exactSizeBody) {
		t.Fatalf("content mismatch: %d bytes", len(got))
	}
}

// noLenReader hides the payload length from net/http, forcing chunked
// transfer-encoding (ContentLength unknown) — the path where oversize can
// only be detected mid-stream by limitErrReader.
type noLenReader struct{ r *bytes.Reader }

func (n noLenReader) Read(p []byte) (int, error) { return n.r.Read(p) }

// signedUnknownLengthRequest signs a PUT whose body arrives with unknown
// length (chunked TE), like a streaming client would.
func signedUnknownLengthRequest(t *testing.T, ts *httptest.Server, path string, body []byte) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, ts.URL+path, noLenReader{bytes.NewReader(body)})
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Amz-Content-Sha256", unsignedPayload)
	signer := v4.NewSigner()
	if err := signer.SignHTTP(context.Background(), aws.Credentials{AccessKeyID: testAK, SecretAccessKey: testSK},
		req, unsignedPayload, "s3", "us-east-1", time.Now()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

// TestPutRejectsOversizeUnknownLength covers the mid-stream rejection:
// without a declared Content-Length the only defense is failing the read.
func TestPutRejectsOversizeUnknownLength(t *testing.T) {
	ts := newCappedServer(t)
	resp := signedUnknownLengthRequest(t, ts, "/bkt/chunked-big.bin", oversizeBody)
	if resp.StatusCode != 400 || !strings.Contains(readAll(t, resp), "EntityTooLarge") {
		t.Fatalf("status=%d want 400 EntityTooLarge", resp.StatusCode)
	}
	h := doSigned(t, http.MethodHead, ts.URL+"/bkt/chunked-big.bin", nil, nil)
	defer h.Body.Close()
	if h.StatusCode != 404 {
		t.Fatalf("rejected object must not exist: %d", h.StatusCode)
	}
}

// TestMultipartCompleteRejectsOversizeAssembly covers the assembled-total
// gate: each part is under the cap but their sum exceeds it — complete must
// refuse before streaming parts into the tier.
func TestMultipartCompleteRejectsOversizeAssembly(t *testing.T) {
	ts := newCappedServer(t)
	cr := doSigned(t, http.MethodPost, ts.URL+"/bkt/mp?uploads", nil, nil)
	var init struct {
		UploadID string `xml:"UploadId"`
	}
	initBody := readAll(t, cr)
	if err := xml.Unmarshal([]byte(initBody), &init); err != nil || init.UploadID == "" {
		t.Fatalf("initiate: %v %q", err, initBody)
	}

	part := bytes.Repeat([]byte("y"), 10) // two legal parts sum to 20 > 16
	var etags []string
	for i, n := range []int{1, 2} {
		pr := doSigned(t, http.MethodPut,
			ts.URL+"/bkt/mp?partNumber="+strconv.Itoa(n)+"&uploadId="+init.UploadID, part[:10-(testCap-15)], nil)
		if pr.StatusCode != 200 {
			t.Fatalf("part %d: %d %s", i+1, pr.StatusCode, readAll(t, pr))
		}
		etags = append(etags, pr.Header.Get("ETag"))
		pr.Body.Close()
	}
	comp := doSigned(t, http.MethodPost, ts.URL+"/bkt/mp?uploadId="+init.UploadID,
		[]byte("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"+etags[0]+"</ETag></Part><Part><PartNumber>2</PartNumber><ETag>"+etags[1]+"</ETag></Part></CompleteMultipartUpload>"),
		map[string]string{"Content-Type": "application/xml"})
	defer comp.Body.Close()
	body := readAll(t, comp)
	if comp.StatusCode != 400 || !strings.Contains(body, "EntityTooLarge") {
		t.Fatalf("complete: status=%d body=%s", comp.StatusCode, body)
	}
	h := doSigned(t, http.MethodHead, ts.URL+"/bkt/mp", nil, nil)
	defer h.Body.Close()
	if h.StatusCode != 404 {
		t.Fatalf("assembled object must not exist: %d", h.StatusCode)
	}
}

// TestUploadPartRejectsOversize ensures single oversized parts die at
// UploadPart time (not silently staged for complete to trip over).
func TestUploadPartRejectsOversize(t *testing.T) {
	ts := newCappedServer(t)
	cr := doSigned(t, http.MethodPost, ts.URL+"/bkt/mp?uploads", nil, nil)
	var init struct {
		UploadID string `xml:"UploadId"`
	}
	initBody := readAll(t, cr)
	if err := xml.Unmarshal([]byte(initBody), &init); err != nil || init.UploadID == "" {
		t.Fatalf("initiate: %v %q", err, initBody)
	}

	pr := doSigned(t, http.MethodPut,
		ts.URL+"/bkt/mp?partNumber=1&uploadId="+init.UploadID, oversizeBody, nil)
	defer pr.Body.Close()
	if pr.StatusCode != 400 || !strings.Contains(readAll(t, pr), "EntityTooLarge") {
		t.Fatalf("uploadpart: %d", pr.StatusCode)
	}
}
