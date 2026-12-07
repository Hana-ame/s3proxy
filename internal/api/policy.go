package api

import (
	"s3proxy/internal/gate"
)

// CredPolicy and AccessConfig are aliased from internal/gate so existing callers
// and tests keep source compatibility while all policy logic lives in internal/gate.
type CredPolicy = gate.CredPolicy
type AccessConfig = gate.AccessConfig

func (s *Server) SetAccessConfig(cfg AccessConfig) {
	s.access = cfg
}

func toS3Err(d *gate.DenyError) *s3Err {
	if d == nil {
		return nil
	}
	return &s3Err{status: d.Status, code: d.Code, message: d.Message}
}

func (s *Server) isPublicReadAllowed(method, bucket, key string) bool {
	return s.activeGate().AllowPublicRead(method, bucket, key)
}

func (s *Server) hasAllowedPrefixRestriction(ak string) ([]string, bool) {
	return s.activeGate().HasPrefixRestriction(ak)
}

func (s *Server) isBucketAllowed(ak, bucket string) bool {
	return s.activeGate().IsBucketAllowed(ak, bucket)
}

func (s *Server) isObjectKeyAllowed(ak, bucket, key string) bool {
	return s.activeGate().IsObjectKeyAllowed(ak, bucket, key)
}

func (s *Server) isCommonPrefixAllowed(ak, bucket, commonPrefix string) bool {
	return s.activeGate().IsCommonPrefixAllowed(ak, bucket, commonPrefix)
}

func (s *Server) checkBulkDeletePolicy(ak, bucket string) *s3Err {
	return toS3Err(s.activeGate().CheckBulkDelete(ak, bucket))
}

func (s *Server) checkCredPolicy(ak, method, bucket, key string) *s3Err {
	return toS3Err(s.activeGate().CheckAccess(ak, method, bucket, key))
}
