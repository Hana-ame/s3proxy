// Package api implements the S3 REST API served by the proxy: SigV4
// authentication, bucket/object operations, listing, copying, multipart
// uploads and bulk deletes, all backed by the tier store (which owns
// placement across storage plugins).
package api

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"s3proxy/internal/gate"
	"s3proxy/internal/tier"
)

// Server is the S3 frontend.
type Server struct {
	tier     *tier.TieredStore
	creds    map[string]string // ak -> sk accepted from clients
	region   string
	baseHost string // optional; enables virtual-host style addressing
	uploads  *uploadStore
	now      func() time.Time

	// maxObjectBytes rejects uploads larger than this at the door
	// (0 = unlimited). Rationale: every stored byte must eventually be
	// migratable to cold pools over links with per-request size caps
	// (Cloudflare proxied tunnels cap at 100MB); an object that can never
	// migrate would sit in the hot pool forever, evicting the cache quota
	// but unreachable by the offload loop. Failing the write early beats
	// a stuck resource. Discovery background: 2026-08 deployment — chatto
	// assets behind a CF-tunneled cold pool made oversized writes a real
	// failure mode, so the limit is enforced per object AND per part AND
	// on multipart complete (assembled total).
	maxObjectBytes     int64
	gate               gate.Authorizer
	access             AccessConfig
	webhooks           []WebhookConfig
	webhookDisp        *webhookDispatcher
	corsAllowedOrigins []string
}

// New wires the frontend to a tiered store. stateDir hosts transient upload
// part state; maxObjectBytes <= 0 disables the size cap.
func New(t *tier.TieredStore, creds map[string]string, region, baseHost, stateDir string, maxObjectBytes int64) (*Server, error) {
	us, err := newUploadStore(stateDir)
	if err != nil {
		return nil, err
	}
	srv := &Server{
		tier:           t,
		creds:          creds,
		region:         region,
		baseHost:       baseHost,
		uploads:        us,
		now:            time.Now,
		maxObjectBytes: maxObjectBytes,
		webhookDisp:    newWebhookDispatcher(),
	}
	srv.gate = gate.NewPolicyAuthorizer(&srv.access)
	return srv, nil
}

// SetNoAuth enables or disables explicit no-auth mode (CI/self-test only).
func (s *Server) SetNoAuth(enabled bool) {
	if enabled {
		s.gate = gate.NewNoopAuthorizer()
	} else {
		s.gate = gate.NewPolicyAuthorizer(&s.access)
	}
}

func (s *Server) activeGate() gate.Authorizer {
	if s.gate != nil {
		return s.gate
	}
	return gate.NewPolicyAuthorizer(&s.access)
}

// Close shuts down background API workers (such as webhook delivery).
func (s *Server) Close() {
	if s.webhookDisp != nil {
		s.webhookDisp.close()
	}
}

// errTooLarge is the S3 error for uploads over the configured cap.
func (s *Server) errTooLarge() *s3Err {
	return &s3Err{
		status:  http.StatusBadRequest,
		code:    "EntityTooLarge",
		message: fmt.Sprintf("Your proposed upload exceeds the maximum allowed size (%d bytes).", s.maxObjectBytes),
	}
}

func newRequestID() string {
	var b [8]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func resolveRequestID(r *http.Request) string {
	if raw := strings.TrimSpace(r.Header.Get("X-Atlas-Request-Id")); len(raw) >= 4 && len(raw) <= 64 {
		valid := true
		for i := 0; i < len(raw); i++ {
			c := raw[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
				valid = false
				break
			}
		}
		if valid {
			return raw
		}
	}
	return newRequestID()
}

// ServeHTTP is the S3 API entry point.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	requestID := resolveRequestID(r)
	w.Header().Set("X-Atlas-Request-Id", requestID)
	// Access log: exactly one line per request carrying method, target,
	// status, bytes, latency and the request id echoed in the response
	// headers (x-amz-request-id). Before this existed the API layer was
	// completely silent — auth failures and 5xx left no trace server-side
	// and could only be diagnosed from client error bodies.
	start := s.now()
	sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	s.serve(sw, r, requestID)
	log.Printf("api: %s %s -> %d %dB %s ip=%s rid=%s",
		r.Method, r.URL.RequestURI(), sw.status, sw.written,
		s.now().Sub(start).Round(100*time.Microsecond),
		hostOnly(r.RemoteAddr), requestID)
	if sw.status == http.StatusUnauthorized || sw.status == http.StatusForbidden || sw.status == http.StatusTooManyRequests {
		log.Printf(`[gate-audit] {"service":"s3proxy","event":"gate_deny","requestId":%q,"method":%q,"path":%q,"status":%d,"noAuth":%t}`,
			requestID, r.Method, r.URL.Path, sw.status, !s.activeGate().Enabled())
	}
}

// statusWriter records the status code and byte count a handler produced so
// the access log can report them. Flush is forwarded because object GET
// streams benefit from chunked flushing behind proxies; without it net/http
// would just buffer more aggressively, but forwarding keeps behavior
// identical to the bare ResponseWriter.
type statusWriter struct {
	http.ResponseWriter
	status  int
	written int64
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 || w.status == http.StatusOK {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	w.written += int64(n)
	return n, err
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request, requestID string) {
	// CORS preflight is answered before auth: browsers probing presigned
	// URLs send OPTIONS without credentials.
	// Unauthenticated health probe for Docker / load balancers (no secrets or data exposed).
	if r.URL.Path == "/healthz" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		if bh, hErr := vhostBucket(r.Host, s.baseHost); hErr == nil && bh == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				if !s.activeGate().Enabled() {
					_, _ = w.Write([]byte(`{"ok":true,"service":"s3-proxy","no_auth":true}`))
				} else {
					_, _ = w.Write([]byte(`{"ok":true,"service":"s3-proxy","no_auth":false}`))
				}
			}
			return
		}
	}

	if r.Method == http.MethodOptions {
		s.handleCORS(w, r, requestID)
		return
	}
	s.applyCORSHeaders(w, r)

	bucket, key, err := parseTarget(r, s.baseHost)
	if err != nil {
		writeError(w, r, &s3Err{status: http.StatusBadRequest, code: "InvalidRequest", message: err.Error()}, requestID)
		return
	}

	// Presigned browser POST carries its SigV4 policy & signature inside multipart form fields.
	if isPresignedPostRequest(r, bucket, key) {
		s.handlePresignedPost(w, r, requestID, bucket)
		return
	}

	g := s.activeGate()

	// Anonymous public-read buckets/prefixes allow GET/HEAD without SigV4,
	// excluding ListMultipartUploads (?uploads) and ListParts (?uploadId).
	if g.Enabled() && g.AllowPublicRead(r.Method, bucket, key) &&
		!(key == "" && r.URL.Query().Has("uploads")) &&
		!r.URL.Query().Has("uploadId") &&
		r.Header.Get("Authorization") == "" &&
		r.URL.Query().Get("X-Amz-Algorithm") == "" {
		q := r.URL.Query()
		if sub := unimplementedSubresource(q); sub != "" {
			writeError(w, r, &s3Err{
				status:  http.StatusNotImplemented,
				code:    "NotImplemented",
				message: fmt.Sprintf("The S3 subresource %q is not implemented by this server.", sub),
			}, requestID)
			return
		}
		if key == "" {
			s.serveBucket(w, r, requestID, "", bucket, q)
		} else {
			s.serveObject(w, r, requestID, "", bucket, key, q)
		}
		return
	}

	var ak string
	if g.Enabled() {
		// Authentication is required for everything else.
		var ok bool
		ak, ok = verifySigV4(r, s.creds, s.now())
		if !ok {
			log.Printf("api: auth rejected %s %s ak=%q ip=%s rid=%s",
				r.Method, r.URL.RequestURI(), claimedAK(r), hostOnly(r.RemoteAddr), requestID)
			writeError(w, r, &s3Err{
				status:  http.StatusForbidden,
				code:    "SignatureDoesNotMatch",
				message: "The request signature we calculated does not match the signature you provided. Check your key and signing method.",
			}, requestID)
			return
		}

		// Multi-tenant / prefix-level credential authorization.
		// POST /<bucket>?delete carries target keys in its XML body, so only
		// enforce non-ReadOnly and bucket-level access here and delegate
		// per-key allowed_prefixes checks to handleDeleteObjects.
		if r.Method == http.MethodPost && bucket != "" && key == "" && r.URL.Query().Has("delete") {
			if perr := s.checkBulkDeletePolicy(ak, bucket); perr != nil {
				writeError(w, r, perr, requestID)
				return
			}
		} else if perr := s.checkCredPolicy(ak, r.Method, bucket, key); perr != nil {
			writeError(w, r, perr, requestID)
			return
		}
	}

	// Service level (no bucket in the target): ListBuckets.
	if bucket == "" {
		switch r.Method {
		case http.MethodGet:
			s.handleListBuckets(w, r, requestID, ak)
		case http.MethodHead:
			// AWS answers bare HEAD with 200 and no body.
			w.WriteHeader(http.StatusOK)
		default:
			writeError(w, r, &s3Err{status: http.StatusMethodNotAllowed, code: "MethodNotAllowed", message: "The specified method is not allowed against this resource."}, requestID)
		}
		return
	}

	q := r.URL.Query()
	if sub := unimplementedSubresource(q); sub != "" {
		writeError(w, r, &s3Err{
			status:  http.StatusNotImplemented,
			code:    "NotImplemented",
			message: fmt.Sprintf("The S3 subresource %q is not implemented by this server.", sub),
		}, requestID)
		return
	}
	if key == "" {
		s.serveBucket(w, r, requestID, ak, bucket, q)
		return
	}
	s.serveObject(w, r, requestID, ak, bucket, key, q)
}

// parseTarget resolves the target bucket and key from either path-style
// (/{bucket}/{key}) or virtual-host style ({bucket}.{baseHost}/{key})
// requests. Returns bucket="" when the request addresses the service root.
//
// Keys are reconstructed from the escaped path so an encoded "%2F" inside a
// segment survives Go's automatic path unescaping as one key character.
func parseTarget(r *http.Request, baseHost string) (bucket, key string, err error) {
	// EscapedPath keeps %2F intact; split on real slashes only.
	segments := strings.Split(strings.TrimPrefix(r.URL.EscapedPath(), "/"), "/")
	bucketHost, hErr := vhostBucket(r.Host, baseHost)
	if hErr != nil {
		return "", "", hErr
	}
	if bucketHost != "" {
		// Virtual-host style: hostname carries the bucket, path is the key.
		bucket = bucketHost
		key = joinSegments(segments)
		return bucket, key, nil
	}
	if len(segments) == 1 && segments[0] == "" {
		return "", "", nil // service root
	}
	if len(segments) > 0 {
		bucket = segments[0]
		key = joinSegments(segments[1:])
	}
	if bucket == "" {
		return "", "", nil
	}
	if !validBucket(bucket) {
		return "", "", errBadBucket
	}
	return bucket, key, nil
}

// joinSegments decodes each escaped segment and rejoins with slashes,
// preserving keys containing literal slashes ("a%2Fb" stays one key with a
// slash inside) AND empty segments ("a//b" and a trailing slash "a/" are
// legal S3 keys, so they must round-trip verbatim). Discovery background:
// the old code skipped empty segments, silently rewriting "dir//file" into
// "dir/file" and turning a trailing-slash key into a plain key.
func joinSegments(segs []string) string {
	parts := make([]string, 0, len(segs))
	for _, seg := range segs {
		if dec, err := urlPathUnescape(seg); err == nil {
			seg = dec
		}
		parts = append(parts, seg)
	}
	return strings.Join(parts, "/")
}

func urlPathUnescape(s string) (string, error) {
	return url.PathUnescape(s)
}

// vhostBucket maps r.Host to a bucket name when virtual-host style is
// enabled; "" means the request is path-style.
func vhostBucket(host, baseHost string) (string, error) {
	if baseHost == "" {
		return "", nil
	}
	// r.Host always carries the port for non-default ports
	// ("bucket.s3.example.com:9000"); the suffix match must be done on
	// the bare hostname or every virtual-host request through a port
	// silently falls back to path-style (bucket parsed from the path,
	// signature mismatch -> 403). Discovery background: 2026-08 review —
	// vhost addressing worked only for default-port setups.
	host = hostOnly(host)
	baseHost = hostOnly(baseHost)
	if host == baseHost {
		return "", nil
	}
	if strings.HasSuffix(host, "."+baseHost) {
		b := strings.TrimSuffix(host, "."+baseHost)
		if b != "" && validBucket(b) {
			return b, nil
		}
		// A subdomain that is not a legal bucket is a bad request target,
		// not a fallback to path style.
		return "", errBadBucket
	}
	return "", nil
}

// hostOnly strips the port from a Host header value, keeping IPv6 literals
// intact (SplitHostPort requires brackets for them, and no port leaves the
// string untouched).
func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

// validBucket mirrors the S3 bucket naming rules loosely: 3-63 chars,
// lowercase alnum, dash and dot. Kept lenient (allows dots and leading
// chars) because several S3-compatible hosts accept more.
func validBucket(b string) bool {
	if len(b) < 3 || len(b) > 63 {
		return false
	}
	var hasLetter bool
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch {
		case c >= 'a' && c <= 'z':
			hasLetter = true
		case c >= '0' && c <= '9':
		case c == '-' || c == '.':
		default:
			return false
		}
	}
	return hasLetter
}

var errBadBucket = errString("bucket name is not valid")

type errString string

func (e errString) Error() string { return string(e) }

// SetCORSAllowedOrigins restricts CORS reflection to an explicit list of allowed origins.
// When empty, CORS falls back to permissive reflection for backward compatibility.
func (s *Server) SetCORSAllowedOrigins(origins []string) {
	cleaned := make([]string, 0, len(origins))
	for _, o := range origins {
		if v := strings.TrimSpace(o); v != "" {
			cleaned = append(cleaned, v)
		}
	}
	s.corsAllowedOrigins = cleaned
}

func (s *Server) isCORSOriginAllowed(origin string) bool {
	if origin == "" {
		return false
	}
	if len(s.corsAllowedOrigins) == 0 {
		return true
	}
	for _, allowed := range s.corsAllowedOrigins {
		if allowed == "*" || allowed == origin {
			return true
		}
	}
	return false
}

// handleCORS answers preflight/per-request CORS requests.
func (s *Server) handleCORS(w http.ResponseWriter, r *http.Request, requestID string) {
	origin := r.Header.Get("Origin")
	if !s.isCORSOriginAllowed(origin) {
		w.WriteHeader(http.StatusOK)
		return
	}
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", origin)
	h.Add("Vary", "Origin")
	h.Set("Access-Control-Allow-Methods", "GET, PUT, HEAD, DELETE, POST, OPTIONS")
	allowedHeaders := []string{
		"Authorization", "Content-Type", "Content-MD5", "Range",
		"x-amz-content-sha256", "x-amz-date", "x-amz-copy-source",
	}
	// Fetch/CORS does not support prefix wildcards like "x-amz-meta-*";
	// explicitly echo any requested x-amz-meta-* headers instead.
	for _, raw := range strings.Split(r.Header.Get("Access-Control-Request-Headers"), ",") {
		hdr := strings.TrimSpace(raw)
		if strings.HasPrefix(strings.ToLower(hdr), "x-amz-meta-") {
			allowedHeaders = append(allowedHeaders, hdr)
		}
	}
	h.Set("Access-Control-Allow-Headers", strings.Join(allowedHeaders, ", "))
	h.Set("Access-Control-Max-Age", "3600")
	w.WriteHeader(http.StatusOK)
}

// applyCORSHeaders attaches CORS headers to non-OPTIONS responses when Origin is allowed.
func (s *Server) applyCORSHeaders(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if !s.isCORSOriginAllowed(origin) {
		return
	}
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", origin)
	h.Add("Vary", "Origin")
	h.Set("Access-Control-Expose-Headers", "ETag, x-amz-request-id")
}

// requestLocation builds the object Location URL used by multipart complete,
// preserving the external host and scheme (behind a TLS terminator the
// X-Forwarded-Proto header tells us the public scheme).
func requestLocation(r *http.Request, bucket, key string) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if fwd := r.Header.Get("X-Forwarded-Proto"); fwd == "https" || fwd == "http" {
		scheme = fwd
	}
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	return scheme + "://" + host + "/" + url.PathEscape(bucket) + "/" + url.PathEscape(key)
}

var unsupportedS3Subresources = []string{
	"acl", "versioning", "lifecycle", "cors", "policy", "tagging",
	"encryption", "replication", "logging", "notification", "website",
	"accelerate", "requestPayment", "object-lock", "legal-hold", "retention",
}

func unimplementedSubresource(q url.Values) string {
	for _, name := range unsupportedS3Subresources {
		if q.Has(name) {
			return name
		}
	}
	return ""
}
