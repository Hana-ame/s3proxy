package gate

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

// DenyError represents a structured authorization denial returned by the gate.
type DenyError struct {
	Status  int
	Code    string
	Message string
}

// Authorizer defines the decoupled access-control boundary for S3 requests.
// When S3_NO_AUTH=true, install NewNoopAuthorizer() to bypass all policy checks cleanly.
type Authorizer interface {
	Enabled() bool
	AllowPublicRead(method, bucket, key string) bool
	AllowResponseOverrides(ak string) bool
	CheckBulkDelete(ak, bucket string) *DenyError
	CheckAccess(ak, method, bucket, key string) *DenyError
	HasPrefixRestriction(ak string) ([]string, bool)
	IsBucketAllowed(ak, bucket string) bool
	IsObjectKeyAllowed(ak, bucket, key string) bool
	IsCommonPrefixAllowed(ak, bucket, commonPrefix string) bool
}

type noopAuthorizer struct{}

// NewNoopAuthorizer returns a passthrough gate for S3_NO_AUTH=true.
func NewNoopAuthorizer() Authorizer { return noopAuthorizer{} }

func (noopAuthorizer) Enabled() bool                                         { return false }
func (noopAuthorizer) AllowPublicRead(string, string, string) bool           { return false }
func (noopAuthorizer) AllowResponseOverrides(string) bool                    { return true }
func (noopAuthorizer) CheckBulkDelete(string, string) *DenyError             { return nil }
func (noopAuthorizer) CheckAccess(string, string, string, string) *DenyError { return nil }
func (noopAuthorizer) HasPrefixRestriction(string) ([]string, bool)          { return nil, false }
func (noopAuthorizer) IsBucketAllowed(string, string) bool                   { return true }
func (noopAuthorizer) IsObjectKeyAllowed(string, string, string) bool        { return true }
func (noopAuthorizer) IsCommonPrefixAllowed(string, string, string) bool     { return true }

type policyAuthorizer struct {
	access *AccessConfig
}

// NewPolicyAuthorizer returns the active multi-tenant S3 policy gate.
func NewPolicyAuthorizer(access *AccessConfig) Authorizer {
	return &policyAuthorizer{access: access}
}

func isReadOnlyMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead
}

func matchPrefixBoundary(target, prefix string) bool {
	if prefix == "" {
		return false
	}
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(target, prefix)
	}
	return target == prefix || strings.HasPrefix(target, prefix+"/")
}

func (g *policyAuthorizer) Enabled() bool { return true }

func (g *policyAuthorizer) AllowPublicRead(method, bucket, key string) bool {
	if !isReadOnlyMethod(method) || bucket == "" || g.access == nil {
		return false
	}
	for _, b := range g.access.PublicReadBuckets {
		if b == bucket {
			return true
		}
	}
	if key != "" {
		target := bucket + "/" + key
		for _, p := range g.access.PublicReadPrefixes {
			if matchPrefixBoundary(target, p) {
				return true
			}
		}
	}
	return false
}

func (g *policyAuthorizer) AllowResponseOverrides(ak string) bool { return ak != "" }

func (g *policyAuthorizer) HasPrefixRestriction(ak string) ([]string, bool) {
	if ak == "" || g.access == nil || len(g.access.CredPolicies) == 0 {
		return nil, false
	}
	pol, ok := g.access.CredPolicies[ak]
	if !ok || len(pol.AllowedPrefixes) == 0 {
		return nil, false
	}
	return pol.AllowedPrefixes, true
}

func (g *policyAuthorizer) IsBucketAllowed(ak, bucket string) bool {
	prefixes, restricted := g.HasPrefixRestriction(ak)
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

func (g *policyAuthorizer) IsObjectKeyAllowed(ak, bucket, key string) bool {
	prefixes, restricted := g.HasPrefixRestriction(ak)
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

func (g *policyAuthorizer) IsCommonPrefixAllowed(ak, bucket, commonPrefix string) bool {
	prefixes, restricted := g.HasPrefixRestriction(ak)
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

func (g *policyAuthorizer) CheckBulkDelete(ak, bucket string) *DenyError {
	if ak == "" || g.access == nil || len(g.access.CredPolicies) == 0 {
		return nil
	}
	pol, ok := g.access.CredPolicies[ak]
	if !ok {
		return nil
	}
	if pol.ReadOnly {
		return &DenyError{
			Status:  http.StatusForbidden,
			Code:    "AccessDenied",
			Message: "Access Denied: read-only credentials cannot perform write operations.",
		}
	}
	if len(pol.AllowedPrefixes) > 0 && !g.IsBucketAllowed(ak, bucket) {
		return &DenyError{
			Status:  http.StatusForbidden,
			Code:    "AccessDenied",
			Message: "Access Denied: target path is outside allowed_prefixes for this credential.",
		}
	}
	return nil
}

func (g *policyAuthorizer) CheckAccess(ak, method, bucket, key string) *DenyError {
	if ak == "" || g.access == nil || len(g.access.CredPolicies) == 0 {
		return nil
	}
	pol, ok := g.access.CredPolicies[ak]
	if !ok {
		return nil
	}
	if pol.ReadOnly && !isReadOnlyMethod(method) {
		return &DenyError{
			Status:  http.StatusForbidden,
			Code:    "AccessDenied",
			Message: "Access Denied: read-only credentials cannot perform write operations.",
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
	return &DenyError{
		Status:  http.StatusForbidden,
		Code:    "AccessDenied",
		Message: "Access Denied: target path is outside allowed_prefixes for this credential.",
	}
}
