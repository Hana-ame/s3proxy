package api

// Tests for aws-chunked (STREAMING-*) upload decoding.
//
// 发现背景:2026-08 部署冒烟测试(经 Cloudflare 的 https 端点)暴露——新版
// boto3 对 https 端点默认使用 STREAMING-UNSIGNED-PAYLOAD-TRAILER(PUT 体是
// aws-chunked 分块帧 + CRC32 trailer),代理此前把整段帧原样存成对象字节,
// GET 回来的是 "e\r\nhello...\r\n0\r\nx-amz-checksum-crc32:...\r\n"。
// 修复:internal/api/chunked.go 增加流式解码器,PUT/UploadPart 两条写路径
// 统一接入,trailer 校验和不匹配返回 S3 BadDigest。

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/xml"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"

	"s3proxy/internal/tier"
)

const streamingUnsigned = "STREAMING-UNSIGNED-PAYLOAD-TRAILER"

// chunkFrame builds an aws-chunked body the way the AWS SDKs do: each chunk
// prefixed with its hex size (plus optional per-chunk signature), then a
// terminating zero chunk and a trailer section.
func chunkFrame(chunks [][]byte, sig string, trailer string) []byte {
	var b bytes.Buffer
	for _, c := range chunks {
		b.WriteString(strconv.FormatInt(int64(len(c)), 16))
		if sig != "" {
			b.WriteString(";chunk-signature=" + sig)
		}
		b.WriteString("\r\n")
		b.Write(c)
		b.WriteString("\r\n")
	}
	b.WriteString("0")
	if sig != "" {
		b.WriteString(";chunk-signature=" + sig)
	}
	b.WriteString("\r\n")
	if trailer != "" {
		b.WriteString(trailer + "\r\n")
	}
	b.WriteString("\r\n")
	return b.Bytes()
}

// sumCRC32 is the CRC32 (IEEE) checksum in the base64 form trailers use.
func sumCRC32(b []byte) string {
	return base64.StdEncoding.EncodeToString([]byte{
		byte(0 >> 24), // placeholder keeps 4-byte layout explicit below
	})[:0] + base64.StdEncoding.EncodeToString(crcBytes(crc32.ChecksumIEEE(b)))
}

func crcBytes(sum uint32) []byte {
	return []byte{byte(sum >> 24), byte(sum >> 16), byte(sum >> 8), byte(sum)}
}

func newStreamingTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	ts, _, _ := newTestServer(t, "hot", "cold", tier.Config{Hot: "hot", Cold: []string{"cold"}})
	doSigned(t, http.MethodPut, ts.URL+"/bkt", nil, nil).Body.Close()
	return ts
}

// signedStreamingRequest signs a request whose payload hash is the literal
// STREAMING-... token (exactly what SDKs send), with a raw framed body.
func signedStreamingRequest(t *testing.T, ts *httptest.Server, method, path string, framed []byte, hdr map[string]string) *http.Response {
	t.Helper()
	r, err := http.NewRequest(method, ts.URL+path, bytes.NewReader(framed))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/octet-stream")
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	r.Header.Set("X-Amz-Content-Sha256", streamingUnsigned)
	signer := v4.NewSigner()
	if err := signer.SignHTTP(context.Background(), aws.Credentials{AccessKeyID: testAK, SecretAccessKey: testSK}, r, streamingUnsigned, "s3", "us-east-1", time.Now()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

// TestPutStreamingTrailerRoundTrip is the regression test for the boto3
// STREAMING-UNSIGNED-PAYLOAD-TRAILER corruption: the stored object must be
// the decoded payload, not the framed stream.
func TestPutStreamingTrailerRoundTrip(t *testing.T) {
	ts := newStreamingTestServer(t)
	payload := []byte("hello from wsl")
	framed := chunkFrame([][]byte{payload}, "", "x-amz-checksum-crc32:"+sumCRC32(payload))

	resp := signedStreamingRequest(t, ts, http.MethodPut, "/bkt/stream.txt", framed, map[string]string{
		"Content-Encoding":             "aws-chunked",
		"x-amz-decoded-content-length": strconv.Itoa(len(payload)),
	})
	if resp.StatusCode != 200 {
		t.Fatalf("PUT status = %d (%s)", resp.StatusCode, readAll(t, resp))
	}

	g := doSigned(t, http.MethodGet, ts.URL+"/bkt/stream.txt", nil, nil)
	defer g.Body.Close()
	got, _ := io.ReadAll(g.Body)
	if !bytes.Equal(got, payload) {
		t.Fatalf("round-trip mismatch: got %q, want %q", got, payload)
	}
}

// TestPutStreamingChecksumMismatch verifies trailer checksum enforcement:
// tampered payload must be rejected with BadDigest and leave no object.
func TestPutStreamingChecksumMismatch(t *testing.T) {
	ts := newStreamingTestServer(t)
	payload := []byte("tampered content")
	framed := chunkFrame([][]byte{payload}, "", "x-amz-checksum-crc32:"+sumCRC32([]byte("different")))

	resp := signedStreamingRequest(t, ts, http.MethodPut, "/bkt/bad.txt", framed, map[string]string{
		"Content-Encoding":             "aws-chunked",
		"x-amz-decoded-content-length": strconv.Itoa(len(payload)),
	})
	if resp.StatusCode != 400 {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	body := readAll(t, resp)
	if !strings.Contains(body, "BadDigest") || !strings.Contains(body, "CRC32") {
		t.Fatalf("want BadDigest/CRC32 in error, got: %s", body)
	}

	h := doSigned(t, http.MethodHead, ts.URL+"/bkt/bad.txt", nil, nil)
	defer h.Body.Close()
	if h.StatusCode != 404 {
		t.Fatalf("object exists after rejected PUT: %d", h.StatusCode)
	}
}

// TestPutStreamingMultiChunkKnownLength covers the eager-verification path:
// with x-amz-decoded-content-length present the caller (io.CopyN) stops at
// exactly `size` bytes, so verification must happen inside that final Read —
// a verify-on-next-read implementation would silently skip it.
func TestPutStreamingMultiChunkKnownLength(t *testing.T) {
	ts := newStreamingTestServer(t)
	a, b := []byte("first chunk; "), []byte("second chunk")
	payload := append(append([]byte{}, a...), b...)
	framed := chunkFrame([][]byte{a, b}, "", "x-amz-checksum-crc32:"+sumCRC32(payload))

	resp := signedStreamingRequest(t, ts, http.MethodPut, "/bkt/multi.bin", framed, map[string]string{
		"Content-Encoding":             "aws-chunked",
		"x-amz-decoded-content-length": strconv.Itoa(len(payload)),
	})
	if resp.StatusCode != 200 {
		t.Fatalf("PUT status = %d (%s)", resp.StatusCode, readAll(t, resp))
	}
}

// TestPutStreamingChunkSignatureStripped covers the signed-chunk framing:
// signatures are stripped from headers/trailers without verification.
func TestPutStreamingChunkSignatureStripped(t *testing.T) {
	ts := newStreamingTestServer(t)
	payload := []byte("signed chunk payload")
	sig := strings.Repeat("ab", 32) // well-formed-looking hex signature

	framed := chunkFrame([][]byte{payload}, sig, "")
	resp := signedStreamingRequest(t, ts, http.MethodPut, "/bkt/sig.bin", framed, map[string]string{
		"Content-Encoding":             "aws-chunked",
		"x-amz-decoded-content-length": strconv.Itoa(len(payload)),
	})
	if resp.StatusCode != 200 {
		t.Fatalf("PUT status = %d (%s)", resp.StatusCode, readAll(t, resp))
	}

	g := doSigned(t, http.MethodGet, ts.URL+"/bkt/sig.bin", nil, nil)
	defer g.Body.Close()
	got, _ := io.ReadAll(g.Body)
	if !bytes.Equal(got, payload) {
		t.Fatalf("got %q want %q", got, payload)
	}
}

// TestMultipartPartStreamingTrailer ensures UploadPart decodes the framing
// too (modern SDKs stream parts the same way as plain PUTs).
func TestMultipartPartStreamingTrailer(t *testing.T) {
	ts := newStreamingTestServer(t)

	cr := doSigned(t, http.MethodPost, ts.URL+"/bkt/mp?uploads", nil, nil)
	var init struct {
		UploadID string `xml:"UploadId"`
	}
	// readAll closes the body; capture the text once for both checks.
	initBody := readAll(t, cr)
	if err := xml.Unmarshal([]byte(initBody), &init); err != nil || init.UploadID == "" {
		t.Fatalf("initiate: %v %q", err, initBody)
	}

	part := []byte("part payload via streaming trailer")
	framed := chunkFrame([][]byte{part}, "", "x-amz-checksum-crc32:"+sumCRC32(part))
	pr := signedStreamingRequest(t, ts, http.MethodPut,
		"/bkt/mp?partNumber=1&uploadId="+init.UploadID, framed, map[string]string{
			"Content-Encoding":             "aws-chunked",
			"x-amz-decoded-content-length": strconv.Itoa(len(part)),
		})
	if pr.StatusCode != 200 {
		t.Fatalf("UploadPart status = %d (%s)", pr.StatusCode, readAll(t, pr))
	}
	etag := pr.Header.Get("ETag")

	comp := doSigned(t, http.MethodPost, ts.URL+"/bkt/mp?uploadId="+init.UploadID,
		[]byte("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"+etag+"</ETag></Part></CompleteMultipartUpload>"),
		map[string]string{"Content-Type": "application/xml"})
	if comp.StatusCode != 200 {
		t.Fatalf("complete: %d (%s)", comp.StatusCode, readAll(t, comp))
	}

	g := doSigned(t, http.MethodGet, ts.URL+"/bkt/mp", nil, nil)
	defer g.Body.Close()
	got, _ := io.ReadAll(g.Body)
	if !bytes.Equal(got, part) {
		t.Fatalf("completed object = %q, want %q", got, part)
	}
}

// --- decoder unit tests (no HTTP layer) ---

func TestDecoderPlainChunksNoTrailers(t *testing.T) {
	payload := []byte("0123456789abcdef") // two 8-byte chunks
	framed := chunkFrame([][]byte{payload[:8], payload[8:]}, "", "")
	dec := newAWSChunkedReader(bytes.NewReader(framed), int64(len(payload)))
	got, err := io.ReadAll(dec)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("got %q want %q", got, payload)
	}
}

func TestDecoderRejectsGarbageSize(t *testing.T) {
	framed := []byte("zz\r\nabc\r\n0\r\n\r\n")
	dec := newAWSChunkedReader(bytes.NewReader(framed), -1)
	if _, err := io.ReadAll(dec); err == nil {
		t.Fatal("want error on non-hex chunk size")
	}
}

func TestDecoderUnknownTrailerIgnored(t *testing.T) {
	payload := []byte("x")
	framed := chunkFrame([][]byte{payload}, "", "x-amz-checksum-crc64nvme:AAAAAA==")
	dec := newAWSChunkedReader(bytes.NewReader(framed), int64(len(payload)))
	if _, err := io.ReadAll(dec); err != nil {
		t.Fatalf("unknown algorithm must not fail the stream: %v", err)
	}
}
