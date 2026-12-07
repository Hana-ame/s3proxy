package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	webhookQueueSize = 256
	webhookWorkers   = 4
)

// WebhookConfig defines an S3-style object event notification target.
type WebhookConfig struct {
	URL              string   `json:"url"`
	Events           []string `json:"events,omitempty"`             // e.g. ["ObjectCreated:*", "ObjectRemoved:*"]
	Bucket           string   `json:"bucket,omitempty"`             // optional bucket filter
	Prefix           string   `json:"prefix,omitempty"`             // optional key prefix filter
	Secret           string   `json:"secret,omitempty"`             // optional HMAC-SHA256 signing secret
	AllowMetadataIPs bool     `json:"allow_metadata_ips,omitempty"` // default false: reject cloud metadata/link-local IPs
	AllowPrivateIPs  bool     `json:"allow_private_ips,omitempty"`  // default false: reject loopback & RFC1918/ULA private IPs
}

type webhookTask struct {
	hook      WebhookConfig
	eventName string
	body      []byte
}

type webhookDispatcher struct {
	client              *http.Client
	allowPrivateClient  *http.Client
	allowMetaOnlyClient *http.Client
	allowAllClient      *http.Client
	ch                  chan webhookTask
	wg                  sync.WaitGroup
	mu                  sync.RWMutex
	closed              bool
}

func mustParseCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

var (
	thisNet       = mustParseCIDR("0.0.0.0/8")      // RFC 1122 "this network" (routes to loopback on Linux)
	cgnatNet      = mustParseCIDR("100.64.0.0/10")  // CGNAT / Alibaba Cloud IMDS (100.100.100.200)
	benchmarkNet  = mustParseCIDR("198.18.0.0/15")  // RFC 2544 benchmarking
	nat64WellKnow = mustParseCIDR("64:ff9b::/96")   // RFC 6052 NAT64 well-known prefix
	nat64LocalNet = mustParseCIDR("64:ff9b:1::/48") // RFC 8215 NAT64 local-use prefix
	sixToFourNet  = mustParseCIDR("2002::/16")      // RFC 3056 6to4
	v4CompatNet   = mustParseCIDR("::/96")          // IPv4-compatible IPv6
)

func extractEmbeddedIPv4(ip net.IP) net.IP {
	if ip == nil || ip.To4() != nil {
		return nil
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return nil
	}
	if nat64WellKnow.Contains(ip16) || v4CompatNet.Contains(ip16) {
		return net.IPv4(ip16[12], ip16[13], ip16[14], ip16[15])
	}
	if sixToFourNet.Contains(ip16) {
		return net.IPv4(ip16[2], ip16[3], ip16[4], ip16[5])
	}
	return nil
}

func isPrivateOrLoopbackIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		if thisNet.Contains(ip4) || cgnatNet.Contains(ip4) || benchmarkNet.Contains(ip4) {
			return true
		}
		return false
	}
	if nat64LocalNet.Contains(ip) {
		return true
	}
	if emb := extractEmbeddedIPv4(ip); emb != nil {
		return isPrivateOrLoopbackIP(emb)
	}
	return false
}

func isMetadataIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	// AWS IPv6 IMDS (fd00:ec2::254) & Alibaba Cloud IMDS (100.100.100.200)
	if ip.Equal(net.ParseIP("fd00:ec2::254")) || ip.Equal(net.ParseIP("100.100.100.200")) {
		return true
	}
	if nat64LocalNet.Contains(ip) {
		ip16 := ip.To16()
		if ip16 != nil && isMetadataIP(net.IPv4(ip16[12], ip16[13], ip16[14], ip16[15])) {
			return true
		}
	}
	if emb := extractEmbeddedIPv4(ip); emb != nil {
		return isMetadataIP(emb)
	}
	return false
}

// checkWebhookPeerIP 是出站 webhook 的唯一 SSRF 判定入口：metadata 规则先于
// private 规则，因为云厂商元数据地址（169.254.169.254、fd00:ec2::254、
// 100.100.100.200）并不属于 RFC1918 私网段 —— 只开 allow_private_ips 时也必须
// 拦住它们。抽成独立函数是为了让两条规则的组合可单独单测，而不必真的去拨号。
func checkWebhookPeerIP(ip net.IP, rejectMetadataIPs, rejectPrivateIPs bool) error {
	if rejectMetadataIPs && isMetadataIP(ip) {
		return errors.New("webhook target resolves to blocked metadata/link-local IP")
	}
	if rejectPrivateIPs && isPrivateOrLoopbackIP(ip) {
		return errors.New("webhook target resolves to blocked private/loopback IP")
	}
	return nil
}

func newWebhookHTTPClient(rejectMetadataIPs, rejectPrivateIPs bool) *http.Client {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	tr := &http.Transport{
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     60 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if !rejectMetadataIPs && !rejectPrivateIPs {
				return dialer.DialContext(ctx, network, addr)
			}
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			for _, ipAddr := range ips {
				if err := checkWebhookPeerIP(ipAddr.IP, rejectMetadataIPs, rejectPrivateIPs); err != nil {
					return nil, err
				}
			}
			var lastErr error
			for _, ipAddr := range ips {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, errors.New("webhook dial failed: no reachable IP")
		},
	}
	return &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func newWebhookDispatcher() *webhookDispatcher {
	d := &webhookDispatcher{
		client:              newWebhookHTTPClient(true, true),
		allowPrivateClient:  newWebhookHTTPClient(true, false),
		allowMetaOnlyClient: newWebhookHTTPClient(false, true),
		allowAllClient:      newWebhookHTTPClient(false, false),
		ch:                  make(chan webhookTask, webhookQueueSize),
	}
	for i := 0; i < webhookWorkers; i++ {
		d.wg.Add(1)
		go d.worker()
	}
	return d
}

func (d *webhookDispatcher) worker() {
	defer d.wg.Done()
	for task := range d.ch {
		d.deliver(task)
	}
}

func (d *webhookDispatcher) deliver(task webhookTask) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, task.hook.URL, bytes.NewReader(task.body))
	if err != nil {
		log.Printf("webhook: build request %s: %v", task.hook.URL, err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-S3-Event", task.eventName)
	if task.hook.Secret != "" {
		mac := hmac.New(sha256.New, []byte(task.hook.Secret))
		mac.Write(task.body)
		req.Header.Set("X-S3-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	cli := d.client
	switch {
	case task.hook.AllowMetadataIPs && task.hook.AllowPrivateIPs:
		cli = d.allowAllClient
	case task.hook.AllowPrivateIPs:
		cli = d.allowPrivateClient
	case task.hook.AllowMetadataIPs:
		cli = d.allowMetaOnlyClient
	}
	resp, err := cli.Do(req)
	if err != nil {
		log.Printf("webhook: post %s failed: %v", task.hook.URL, err)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		log.Printf("webhook: post %s returned HTTP %d", task.hook.URL, resp.StatusCode)
	}
}

func (d *webhookDispatcher) enqueue(task webhookTask) {
	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return
	}
	select {
	case d.ch <- task:
	default:
		log.Printf("webhook: queue full, dropping %s for %s", task.eventName, task.hook.URL)
	}
	d.mu.RUnlock()
}

func (d *webhookDispatcher) close() {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = true
	close(d.ch)
	d.mu.Unlock()
	d.wg.Wait()
	for _, c := range []*http.Client{
		d.client,
		d.allowPrivateClient,
		d.allowMetaOnlyClient,
		d.allowAllClient,
	} {
		c.CloseIdleConnections()
	}
}

func (s *Server) SetWebhooks(hooks []WebhookConfig) {
	s.webhooks = hooks
}

func matchWebhookEvent(patterns []string, eventName string) bool {
	if len(patterns) == 0 {
		return true
	}
	short := strings.TrimPrefix(eventName, "s3:")
	for _, pat := range patterns {
		p := strings.TrimPrefix(strings.TrimSpace(pat), "s3:")
		if p == "*" || p == short {
			return true
		}
		if strings.HasSuffix(p, "*") && strings.HasPrefix(short, strings.TrimSuffix(p, "*")) {
			return true
		}
	}
	return false
}

func (s *Server) emitObjectEvent(eventName, bucket, key, etag string, size int64) {
	if len(s.webhooks) == 0 || s.webhookDisp == nil {
		return
	}
	now := s.now().UTC().Format(time.RFC3339)
	payloadObj := map[string]any{
		"Records": []map[string]any{
			{
				"eventVersion": "2.1",
				"eventSource":  "s3proxy:s3",
				"awsRegion":    s.region,
				"eventTime":    now,
				"eventName":    eventName,
				"s3": map[string]any{
					"bucket": map[string]any{"name": bucket},
					"object": map[string]any{
						"key":  key,
						"size": size,
						"eTag": strings.Trim(etag, "\""),
					},
				},
			},
		},
	}
	body, err := json.Marshal(payloadObj)
	if err != nil {
		return
	}

	for _, hook := range s.webhooks {
		if hook.URL == "" {
			continue
		}
		if hook.Bucket != "" && hook.Bucket != bucket {
			continue
		}
		if hook.Prefix != "" && !strings.HasPrefix(key, hook.Prefix) {
			continue
		}
		if !matchWebhookEvent(hook.Events, eventName) {
			continue
		}
		s.webhookDisp.enqueue(webhookTask{
			hook:      hook,
			eventName: eventName,
			body:      body,
		})
	}
}
