package gate

import (
	"net/url"
	"strings"
	"testing"
)

// canonicalQuery 随 SigV4 验签迁到 gate 包后，这条测试也跟着实现走 ——
// 留在 api 包里只能测到一层适配壳，且拿不到未导出的规范化函数。
func TestCanonicalQueryEncoding(t *testing.T) {
	u, _ := url.Parse("http://s3.example.com/?a=1&b=hello%20world&a=2")
	q := canonicalQuery(u)
	if !strings.Contains(q, "a=1") || !strings.Contains(q, "a=2") || !strings.Contains(q, "b=hello%20world") {
		t.Fatalf("canonical query mismatch: %q", q)
	}
	if strings.Index(q, "a=1") > strings.Index(q, "a=2") {
		t.Fatal("canonical query not sorted")
	}
}
