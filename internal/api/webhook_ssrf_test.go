package api

import (
	"context"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
)

// Note: when offline (OFFLINE=1), skip s3proxy network/toolchain-dependent tests.
func TestWebhookAllowPrivateStillBlocksMetadataIP(t *testing.T) {
	if os.Getenv("OFFLINE") == "1" {
		t.Skip("无外网连接（OFFLINE=1），跳过 s3proxy 测试")
	}
	cli := newWebhookHTTPClient(true, false)
	tr, ok := cli.Transport.(*http.Transport)
	if !ok || tr.DialContext == nil {
		t.Fatalf("expected *http.Transport with custom DialContext")
	}
	_, err := tr.DialContext(context.Background(), "tcp", net.JoinHostPort("169.254.169.254", "80"))
	if err == nil || !strings.Contains(err.Error(), "metadata") {
		t.Fatalf("expected metadata IP to be blocked when rejectMetadataIPs=true, rejectPrivateIPs=false; got err=%v", err)
	}
}

func TestWebhookSSRFAlibabaIMDSAndMulticast(t *testing.T) {
	if !isMetadataIP(net.ParseIP("100.100.100.200")) {
		t.Fatal("expected Alibaba Cloud IMDS 100.100.100.200 to be classified as metadata IP")
	}
	if !isPrivateOrLoopbackIP(net.ParseIP("224.0.0.1")) {
		t.Fatal("expected multicast 224.0.0.1 to be blocked by isPrivateOrLoopbackIP")
	}
}

// allow_private_ips=true 只放开私网/环回，不能连带放开云厂商元数据地址。
// 阿里云 100.100.100.200 既不属于 RFC1918 也不属于 link-local，必须靠显式的
// metadata 判定拦住 —— 否则一个开了私网 webhook 的部署可以把请求打进 ECS
// 元数据服务（读 RAM 临时凭据）。
func TestWebhookAllowPrivateStillBlocksAlibabaIMDS(t *testing.T) {
	cli := newWebhookHTTPClient(true, false)
	tr, ok := cli.Transport.(*http.Transport)
	if !ok || tr.DialContext == nil {
		t.Fatalf("expected *http.Transport with custom DialContext")
	}

	for _, addr := range []string{"100.100.100.200:80", "169.254.169.254:80"} {
		_, err := tr.DialContext(context.Background(), "tcp", addr)
		if err == nil || !strings.Contains(err.Error(), "metadata") {
			t.Fatalf("%s must be rejected as metadata IP when allow_private_ips=true, allow_metadata_ips=false; got err=%v", addr, err)
		}
	}

	// 私网地址在 allow_private_ips=true 时必须放行（同一判定函数，不应被 metadata 规则误伤）。
	if err := checkWebhookPeerIP(net.ParseIP("10.0.0.7"), true, false); err != nil {
		t.Fatalf("private peer must stay reachable when allow_private_ips=true; got err=%v", err)
	}
	// 反过来：关掉 allow_metadata_ips 但打开 allow_private_ips，多播仍应被私网规则拦住。
	if err := checkWebhookPeerIP(net.ParseIP("224.0.0.1"), false, true); err == nil {
		t.Fatal("multicast must be rejected when allow_private_ips=false")
	}
}
