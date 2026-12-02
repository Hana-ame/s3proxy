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

// matchPrefixBoundary checks whether target ("bucket/key" or "bucket/") falls
// under prefix on a path-segment boundary, so "bucket/dir" matches "bucket/dir"
// and "bucket/dir/file" but never "bucket/dir-secret".
func matchPrefixBoundary(target, prefix string) bool {
	if prefix == "" {
		return false
	}
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(target, prefix)
	}
	return target == prefix || strings.HasPrefix(target, prefix+"/")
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
			if matchPrefixBoundary(target, p) {
				return true
			}
		}
	}
	return false
}

func (s *Server) hasAllowedPrefixRestriction(ak string) ([]string, bool) {
	if ak == "" || len(s.access.CredPolicies) == 0 {
		return nil, false
	}
	pol, ok := s.access.CredPolicies[ak]
	if !ok || len(pol.AllowedPrefixes) == 0 {
		return nil, false
	}
	return pol.AllowedPrefixes, true
}

func (s *Server) isBucketAllowed(ak, bucket string) bool {
	prefixes, restricted := s.hasAllowedPrefixRestriction(ak)
	if !restricted {
		return true
	}
	for _, p := range prefixes {
		if p == "" {
			continue
		}
		if matchPrefixBoundary(bucket+"/", p) || p == bucket || strings.HasPrefix(p, bucket+"/") {
			return true
		}
	}
	return false
}

func (s *Server) isObjectKeyAllowed(ak, bucket, key string) bool {
	prefixes, restricted := s.hasAllowedPrefixRestriction(ak)
	if !restricted {
		return true
	}
	target := bucket + "/" + key
	for _, p := range prefixes {
		if matchPrefixBoundary(target, p) {
			return true
		}
	}
	return false
}

func (s *Server) isCommonPrefixAllowed(ak, bucket, commonPrefix string) bool {
	prefixes, restricted := s.hasAllowedPrefixRestriction(ak)
	if !restricted {
		return true
	}
	fullCP := bucket + "/" + commonPrefix
	for _, p := range prefixes {
		if p == "" {
			continue
		}
		if matchPrefixBoundary(fullCP, p) || strings.HasPrefix(p, fullCP) {
			return true
		}
	}
	return false
}

func (s *Server) checkBulkDeletePolicy(ak, bucket string) *s3Err {
	if s.noAuth || ak == "" || len(s.access.CredPolicies) == 0 {
		return nil
	}
	pol, ok := s.access.CredPolicies[ak]
	if !ok {
		return nil
	}
	if pol.ReadOnly {
		return &s3Err{
			status:  http.StatusForbidden,
			code:    "AccessDenied",
			message: "Access Denied: read-only credentials cannot perform write operations.",
		}
	}
	if len(pol.AllowedPrefixes) > 0 && !s.isBucketAllowed(ak, bucket) {
		return &s3Err{
			status:  http.StatusForbidden,
			code:    "AccessDenied",
			message: "Access Denied: target path is outside allowed_prefixes for this credential.",
		}
	}
	return nil
}

func (s *Server) checkCredPolicy(ak, method, bucket, key string) *s3Err {
	if s.noAuth || ak == "" || len(s.access.CredPolicies) == 0 {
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
		if matchPrefixBoundary(target, p) || (key == "" && isReadOnlyMethod(method) && (p == bucket || strings.HasPrefix(p, bucket+"/"))) {
			return nil
		}
	}
	return &s3Err{
		status:  http.StatusForbidden,
		code:    "AccessDenied",
		message: "Access Denied: target path is outside allowed_prefixes for this credential.",
	}
}
