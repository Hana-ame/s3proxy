package api

import (
	"net/http"
	"strings"
)

// CredPolicy restricts an authenticated access key to read-only operations
// and/or specific "bucket/" or "bucket/prefix/" paths. Zero value = full access.
type CredPolicy struct {
	ReadOnly        bool     `json:"read_only,omitempty"`
	AllowedPrefixes []string `json:"allowed_prefixes,omitempty"`
}

// AccessConfig configures multi-tenant credential policies and anonymous public-read rules.
type AccessConfig struct {
	CredPolicies       map[string]CredPolicy // ak -> policy
	PublicReadBuckets  []string              // buckets allowing anonymous GET/HEAD
	PublicReadPrefixes []string              // "bucket/prefix/" allowing anonymous GET/HEAD
}

func (s *Server) SetAccessConfig(cfg AccessConfig) {
	s.access = cfg
}

func isReadOnlyMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead
}

func (s *Server) isPublicReadAllowed(method, bucket, key string) bool {
	if !isReadOnlyMethod(method) || bucket == "" {
		return false
	}
	for _, b := range s.access.PublicReadBuckets {
		if b == bucket {
			return true
		}
	}
	if key != "" {
		target := bucket + "/" + key
		for _, p := range s.access.PublicReadPrefixes {
			if p != "" && strings.HasPrefix(target, p) {
				return true
			}
		}
	}
	return false
}

func (s *Server) checkCredPolicy(ak, method, bucket, key string) *s3Err {
	if ak == "" || len(s.access.CredPolicies) == 0 {
		return nil
	}
	pol, ok := s.access.CredPolicies[ak]
	if !ok {
		return nil
	}
	if pol.ReadOnly && !isReadOnlyMethod(method) {
		return &s3Err{
			status:  http.StatusForbidden,
			code:    "AccessDenied",
			message: "Access Denied: read-only credentials cannot perform write operations.",
		}
	}
	if len(pol.AllowedPrefixes) == 0 || bucket == "" {
		return nil
	}
	target := bucket + "/"
	if key != "" {
		target = bucket + "/" + key
	}
	for _, p := range pol.AllowedPrefixes {
		if p == "" {
			continue
		}
		if strings.HasPrefix(target, p) || (key == "" && isReadOnlyMethod(method) && strings.HasPrefix(p, bucket+"/")) {
			return nil
		}
	}
	return &s3Err{
		status:  http.StatusForbidden,
		code:    "AccessDenied",
		message: "Access Denied: target path is outside allowed_prefixes for this credential.",
	}
}
