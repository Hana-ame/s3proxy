package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"
)

// WebhookConfig defines an S3-style object event notification target.
type WebhookConfig struct {
	URL    string   `json:"url"`
	Events []string `json:"events,omitempty"` // e.g. ["ObjectCreated:*", "ObjectRemoved:*"]
	Bucket string   `json:"bucket,omitempty"` // optional bucket filter
	Prefix string   `json:"prefix,omitempty"` // optional key prefix filter
	Secret string   `json:"secret,omitempty"` // optional HMAC-SHA256 signing secret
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
	if len(s.webhooks) == 0 {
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
		h := hook
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL, bytes.NewReader(body))
			if err != nil {
				log.Printf("webhook: build request %s: %v", h.URL, err)
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-S3-Event", eventName)
			if h.Secret != "" {
				mac := hmac.New(sha256.New, []byte(h.Secret))
				mac.Write(body)
				req.Header.Set("X-S3-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				log.Printf("webhook: post %s failed: %v", h.URL, err)
				return
			}
			resp.Body.Close()
		}()
	}
}
