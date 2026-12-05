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
