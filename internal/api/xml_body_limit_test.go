package api

// AUDIT-LOCK-7: XML 请求体的 2 MiB 上限必须"读满 +1 字节再判超限"。
//
// 发现背景（2026-12 审计）：handleDeleteObjects / handleCompleteMultipart 原来用
// io.ReadAll(io.LimitReader(verifiedBody, 2<<20))。io.LimitReader 在配额耗尽时
// 直接返回 io.EOF，底层 sha256VerifyReader 永远等不到真实 EOF，于是
// X-Amz-Content-Sha256 的摘要比对被静默跳过；超限请求则被 xml.Unmarshal 当成
// 语法错误，对外报 MalformedXML（误导客户端去修 XML，而不是修大小）。
//
// 现在的契约：
//   1. 超限（>2 MiB）→ 400 MaxMessageLengthExceeded，不进入 XML 解析；
//   2. 未超限 → 必须读到真实 EOF，摘要不符时返回 XAmzContentSHA256Mismatch；
//   3. 未超限且摘要正确 → 正常处理（证明 +1 读取没有破坏正常路径）。
//
// 回归signature：把 maxXMLBodyBytes+1 改回 2<<20，第 1 条立刻变 MalformedXML。

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"s3proxy/internal/tier"
)

const xmlBodyCap = 2 << 20

// buildDeleteBody 生成一个 Well-formed 的 DeleteObjects 请求体。
// 用大量 Key 把体积顶到 target 字节以上：这样"超限"与"XML 语法错误"是两件事，
// 能明确区分服务端到底走了哪条分支。
func buildDeleteBody(target int) []byte {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><Delete><Quiet>true</Quiet>`)
	for i := 0; b.Len() < target; i++ {
		fmt.Fprintf(&b, "<Object><Key>k/%08d.bin</Key></Object>", i)
	}
	b.WriteString("</Delete>")
	return []byte(b.String())
}

func TestDeleteObjectsOversizeBodyRejectedExplicitly(t *testing.T) {
	ts, _, _ := newTestServer(t, "hot", "cold", tier.Config{Hot: "hot", Cold: []string{"cold"}})
	if resp := doSigned(t, http.MethodPut, ts.URL+"/bkt", nil, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("create bucket: %d %s", resp.StatusCode, readAll(t, resp))
	}

	body := buildDeleteBody(xmlBodyCap + 4096)
	if len(body) <= xmlBodyCap {
		t.Fatalf("test body must exceed cap, got %d", len(body))
	}

	resp := doSigned(t, http.MethodPost, ts.URL+"/bkt?delete", body, nil)
	got := readAll(t, resp)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", resp.StatusCode, got)
	}
	if !strings.Contains(got, "MaxMessageLengthExceeded") {
		t.Fatalf("expected MaxMessageLengthExceeded (explicit size error), got %s", got)
	}
	if strings.Contains(got, "MalformedXML") {
		t.Fatalf("oversize body must not be reported as MalformedXML: %s", got)
	}
}

func TestDeleteObjectsDigestStillVerifiedUnderLimit(t *testing.T) {
	ts, _, _ := newTestServer(t, "hot", "cold", tier.Config{Hot: "hot", Cold: []string{"cold"}})
	if resp := doSigned(t, http.MethodPut, ts.URL+"/bkt", nil, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("create bucket: %d %s", resp.StatusCode, readAll(t, resp))
	}

	body := buildDeleteBody(1024)
	if len(body) > xmlBodyCap {
		t.Fatalf("test body should stay under cap, got %d", len(body))
	}

	// 签名与 x-amz-content-sha256 头都按"另一份 body"的摘要算，因此 SigV4 本身合法，
	// 只有流式摘要比对能发现不符 —— 这正是被 LimitReader 静默跳过的那一步。
	wrongDigest := sha256Hex(bytes.Repeat([]byte("z"), 32))
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/bkt?delete", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Amz-Content-Sha256", wrongDigest)
	req = signRequest(t, req, wrongDigest)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got := readAll(t, resp)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(got, "XAmzContentSHA256Mismatch") {
		t.Fatalf("want 400 XAmzContentSHA256Mismatch, got %d %s", resp.StatusCode, got)
	}
}

func TestDeleteObjectsAtUnderCapStillWorks(t *testing.T) {
	ts, _, _ := newTestServer(t, "hot", "cold", tier.Config{Hot: "hot", Cold: []string{"cold"}})
	if resp := doSigned(t, http.MethodPut, ts.URL+"/bkt", nil, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("create bucket: %d %s", resp.StatusCode, readAll(t, resp))
	}
	key := "k/00000000.bin"
	if resp := doSigned(t, http.MethodPut, ts.URL+"/bkt/"+key, []byte("payload"), nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("put object: %d %s", resp.StatusCode, readAll(t, resp))
	}

	// 只删一个 Key，body 远小于上限：正常路径必须仍然工作（+1 读取不得多读/少读）。
	body := []byte(`<?xml version="1.0" encoding="UTF-8"?><Delete><Quiet>true</Quiet><Object><Key>` + key + `</Key></Object></Delete>`)
	resp := doSigned(t, http.MethodPost, ts.URL+"/bkt?delete", body, nil)
	got := readAll(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete: %d %s", resp.StatusCode, got)
	}
	if head := doSigned(t, http.MethodHead, ts.URL+"/bkt/"+key, nil, nil); head.StatusCode != http.StatusNotFound {
		t.Fatalf("object should be gone, HEAD = %d", head.StatusCode)
	}
}
