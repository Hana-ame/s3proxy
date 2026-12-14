package api

// Object operations: GET/HEAD (with Range and conditional headers), PUT
// (plain and copy-source based), DELETE. Multipart sub-resources (uploadId
// / partNumber / uploads) are dispatched into multipart.go.

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"hash"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"s3proxy/internal/gate"
	"s3proxy/internal/store"
	"s3proxy/internal/tier"
)

// serveObject dispatches one object-scoped request.
func (s *Server) serveObject(w http.ResponseWriter, r *http.Request, requestID, ak, bucket, key string, q url.Values) {
	// Every object op requires the bucket to exist; AWS answers
	// NoSuchBucket (404) otherwise. Without the gate the tier lazily
	// auto-created the bucket on first write, so a typo'd PUT silently
	// minted a bucket and GETs on a missing bucket reported NoSuchKey.
	// Discovery background: 2026-08 review.
	if err := s.tier.HeadBucket(r.Context(), bucket); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, r, errNotFoundBucket(bucket), requestID)
			return
		}
		writeError(w, r, fmtErr("%v", err), requestID)
		return
	}
	// Every uploadId below is used in filesystem paths by the multipart
	// staging area; a non-hex id (path traversal, arbitrary bytes) is
	// answered NoSuchUpload before any path is built. Discovery
	// background: 2026-08 review — see validUploadID in multipart.go.
	noSuchUpload := func() {
		writeError(w, r, &s3Err{status: http.StatusNotFound, code: "NoSuchUpload", message: "The specified multipart upload does not exist."}, requestID)
	}
	if uid := q.Get("uploadId"); q.Has("uploadId") && !validUploadID(uid) {
		noSuchUpload()
		return
	}
	switch r.Method {
	case http.MethodGet:
		if q.Has("uploadId") {
			// ListParts: GET /key?uploadId=... — the staged parts are the
			// subject, not the (not yet existing) final object.
			s.handleListParts(w, r, requestID, bucket, key, q.Get("uploadId"))
			return
		}
		s.handleGetObject(w, r, requestID, ak, bucket, key)
	case http.MethodHead:
		s.handleHeadObject(w, r, requestID, bucket, key)
	case http.MethodPut:
		switch {
		case q.Has("partNumber") && q.Has("uploadId"):
			s.handleUploadPart(w, r, requestID, ak, bucket, key, q)
		case r.Header.Get("x-amz-copy-source") != "":
			if (r.Header.Get("Authorization") != "" || r.URL.Query().Get("X-Amz-Signature") != "") && !gate.RequestSignedHeader(r, "x-amz-copy-source") {
				writeError(w, r, &s3Err{
					status:  http.StatusForbidden,
					code:    "AccessDenied",
					message: "x-amz-copy-source header must be included in SigV4 SignedHeaders.",
				}, requestID)
				return
			}
			s.handleCopyObject(w, r, requestID, ak, bucket, key)
		case hasUnimplementedSubresource(q):
			// PUT /key?acl etc. must not reach the plain PUT path, which
			// would REPLACE the object bytes with the sub-resource XML.
			subresourceNotImplemented(w, r, requestID)
			return
		default:
			s.handlePutObject(w, r, requestID, bucket, key)
		}
	case http.MethodDelete:
		if q.Has("uploadId") {
			// AbortMultipartUpload. A second abort of the same upload must
			// yield NoSuchUpload (404), not a silent 204.
			if err := s.uploads.abort(bucket, key, q.Get("uploadId")); err != nil {
				if errors.Is(err, store.ErrNotFound) {
					writeError(w, r, &s3Err{status: http.StatusNotFound, code: "NoSuchUpload", message: "The specified multipart upload does not exist."}, requestID)
					return
				}
				writeError(w, r, fmtErr("%v", err), requestID)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if hasUnimplementedSubresource(q) {
			// DELETE /key?tagging etc. must not delete the object — S3
			// clients use these to remove sub-resources, not the object.
			subresourceNotImplemented(w, r, requestID)
			return
		}
		if err := s.tier.DeleteObject(r.Context(), bucket, key); err != nil {
			writeError(w, r, fmtErr("%v", err), requestID)
			return
		}
		s.emitObjectEvent("s3:ObjectRemoved:Delete", bucket, key, "", 0)
		w.WriteHeader(http.StatusNoContent)
	case http.MethodPost:
		switch {
		case q.Has("uploadId"):
			s.handleCompleteMultipart(w, r, requestID, bucket, key, q)
		case q.Has("uploads"):
			// Initiate multipart: POST /key?uploads (flag-style param, no
			// value), so Has() not Get().
			s.handleCreateMultipartUpload(w, r, requestID, bucket, key)
		default:
			writeError(w, r, &s3Err{status: http.StatusNotImplemented, code: "NotImplemented", message: "POST is only supported for multipart completes."}, requestID)
		}
	default:
		writeError(w, r, &s3Err{status: http.StatusMethodNotAllowed, code: "MethodNotAllowed", message: "The specified method is not allowed against this resource."}, requestID)
	}
}

// parseRange parses an S3 Range header into a store.Range.
func parseRange(header string, size int64) (store.Range, bool, error) {
	if header == "" {
		return store.Range{}, false, nil
	}
	if !strings.HasPrefix(header, "bytes=") {
		return store.Range{}, false, errors.New("unsupported range unit")
	}
	spec := strings.TrimPrefix(header, "bytes=")
	if strings.Contains(spec, ",") || spec == "" {
		return store.Range{}, false, errors.New("only single ranges are supported")
	}
	parts := strings.SplitN(spec, "-", 2)
	if len(parts) != 2 {
		return store.Range{}, true, errors.New("invalid range format")
	}
	if strings.TrimSpace(parts[0]) == "" {
		suffix, err := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
		if err != nil || suffix <= 0 {
			return store.Range{}, false, errors.New("invalid suffix range")
		}
		if size == 0 {
			return store.Range{}, true, errors.New("range not satisfiable for empty object")
		}
		if suffix > size {
			suffix = size
		}
		return store.Range{Start: size - suffix, End: size - 1}, true, nil
	}
	start, err := strconv.ParseInt(strings.TrimSpace(parts[0]), 10, 64)
	if err != nil || start < 0 {
		return store.Range{}, false, errors.New("invalid start range")
	}
	if start >= size {
		return store.Range{}, true, errors.New("start beyond object size")
	}
	if strings.TrimSpace(parts[1]) == "" {
		return store.Range{Start: start, End: -1}, true, nil
	}
	end, err := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
	if err != nil || end < start {
		// A syntactically valid but unsatisfiable single range ("bytes=5-2")
		// must answer 416 InvalidRange like AWS, not fall through to the
		// full object. The ok flag tells the handler the header WAS a range
		// so it can send the 416. Discovery background: 2026-08 review —
		// this branch returned ok=false, so the caller's `rngErr != nil &&
		// isRange` guard missed it and served 200 with the entire body.
		return store.Range{}, true, errors.New("invalid end range")
	}
	if end >= size {
		end = size - 1
	}
	return store.Range{Start: start, End: end}, true, nil
}

// checkConditional evaluates the S3 conditional GET headers against the
// entry; returns an *s3Err to send (nil = proceed). Note that GET with
// If-None-Match matching returns 304 Not Modified, not 412.
func checkConditional(r *http.Request, e *tier.Entry) *s3Err {
	if im := r.Header.Get("If-Match"); im != "" {
		if !etagMatches(im, e.ETag) {
			return &s3Err{status: http.StatusPreconditionFailed, code: "PreconditionFailed", message: "At least one of the pre-conditions you specified did not hold."}
		}
	}
	if inm := r.Header.Get("If-None-Match"); inm != "" {
		if etagMatches(inm, e.ETag) {
			return &s3Err{status: http.StatusNotModified, code: "NotModified", message: "Not Modified"}
		}
	}
	if ius := r.Header.Get("If-Unmodified-Since"); ius != "" {
		if t, err := http.ParseTime(ius); err == nil && e.LastModified.After(t) {
			return &s3Err{status: http.StatusPreconditionFailed, code: "PreconditionFailed", message: "At least one of the pre-conditions you specified did not hold."}
		}
	}
	if ims := r.Header.Get("If-Modified-Since"); ims != "" {
		if t, err := http.ParseTime(ims); err == nil && !e.LastModified.After(t) {
			return &s3Err{status: http.StatusNotModified, code: "NotModified", message: "Not Modified"}
		}
	}
	return nil
}

// etagMatches compares a client-supplied etag list (comma separated, each
// may be quoted or a bare hex and * is a wildcard) with our stored etag.
func etagMatches(list, etag string) bool {
	ours := strings.Trim(etag, `"`)
	valid := ours != ""
	for _, item := range strings.Split(list, ",") {
		t := strings.TrimSpace(strings.Trim(item, `"`))
		if t == "*" || (valid && strings.EqualFold(t, ours)) {
			return true
		}
	}
	return false
}

// writeObjectHeaders emits the common metadata headers for GET/HEAD.
func writeObjectHeaders(w http.ResponseWriter, e *tier.Entry) {
	h := w.Header()
	if e.ETag != "" {
		h.Set("ETag", e.ETag)
	}
	if e.ContentType != "" {
		h.Set("Content-Type", e.ContentType)
	}
	if !e.LastModified.IsZero() {
		h.Set("Last-Modified", e.LastModified.UTC().Format(http.TimeFormat))
	}
	for k, v := range e.Metadata {
		h.Set("x-amz-meta-"+k, v)
	}
	sc := e.StorageClass
	if sc == "" {
		sc = "STANDARD"
	}
	if sc != "STANDARD" {
		h.Set("x-amz-storage-class", sc)
	}
	h.Set("Accept-Ranges", "bytes")
}

func (s *Server) handleGetObject(w http.ResponseWriter, r *http.Request, requestID, ak, bucket, key string) {
	q := r.URL.Query()
	respCT := q.Get("response-content-type")
	respCD := q.Get("response-content-disposition")
	if (respCT != "" || respCD != "") && !s.activeGate().AllowResponseOverrides(ak) {
		writeError(w, r, &s3Err{
			status:  http.StatusBadRequest,
			code:    "InvalidRequest",
			message: "Request specific response headers cannot be used for anonymous GET requests.",
		}, requestID)
		return
	}

	e, err := s.tier.HeadObject(r.Context(), bucket, key)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, r, errNotFoundKey(bucket, key), requestID)
			return
		}
		writeError(w, r, fmtErr("%v", err), requestID)
		return
	}
	if cerr := checkConditional(r, &e); cerr != nil {
		if cerr.code == "NotModified" {
			writeObjectHeaders(w, &e)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		writeError(w, r, cerr, requestID)
		return
	}
	rng, isRange, rngErr := parseRange(r.Header.Get("Range"), e.Size)
	if rngErr != nil && isRange {
		w.Header().Set("Content-Range", "bytes */"+strconv.FormatInt(e.Size, 10))
		writeError(w, r, &s3Err{status: http.StatusRequestedRangeNotSatisfiable, code: "InvalidRange", message: "The requested range is not satisfiable."}, requestID)
		return
	}
	if !isRange {
		// parseRange's zero value is {0,0} (a one-byte slice), which would
		// make an unconditional GET return a single byte. Normalize a
		// rangeless request to the full object here so the backend never
		// has to guess between "no range" and "first byte".
		rng = store.Range{Start: 0, End: -1}
	}
	res, fresh, err := s.tier.GetObject(r.Context(), bucket, key, rng)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, r, errNotFoundKey(bucket, key), requestID)
			return
		}
		writeError(w, r, fmtErr("%v", err), requestID)
		return
	}
	defer res.Body.Close()
	e = fresh

	writeObjectHeaders(w, &e)
	span := res.Span
	status := http.StatusOK
	if isRange && span.Start >= 0 && span.Start < e.Size {
		status = http.StatusPartialContent
		w.Header().Set("Content-Range", "bytes "+strconv.FormatInt(span.Start, 10)+"-"+strconv.FormatInt(span.End, 10)+"/"+strconv.FormatInt(e.Size, 10))
		w.Header().Set("Content-Length", strconv.FormatInt(span.End-span.Start+1, 10))
	} else {
		w.Header().Set("Content-Length", strconv.FormatInt(e.Size, 10))
	}
	// response-content-* overrides used by authenticated / presigned downloads.
	if respCT != "" {
		w.Header().Set("Content-Type", respCT)
	}
	if respCD != "" {
		w.Header().Set("Content-Disposition", respCD)
	}
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		io.Copy(w, res.Body)
	}
}

func (s *Server) handleHeadObject(w http.ResponseWriter, r *http.Request, requestID, bucket, key string) {
	e, err := s.tier.HeadObject(r.Context(), bucket, key)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, r, errNotFoundKey(bucket, key), requestID)
			return
		}
		writeError(w, r, fmtErr("%v", err), requestID)
		return
	}
	if cerr := checkConditional(r, &e); cerr != nil {
		if cerr.code == "NotModified" {
			writeObjectHeaders(w, &e)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		writeError(w, r, cerr, requestID)
		return
	}
	writeObjectHeaders(w, &e)
	w.Header().Set("Content-Length", strconv.FormatInt(e.Size, 10))
	w.WriteHeader(http.StatusOK)
}

// checkUploadSize rejects known-oversize uploads before any byte is read.
// Returns nil when no cap is configured.
func (s *Server) checkUploadSize(declared int64) *s3Err {
	if s.maxObjectBytes > 0 && declared > s.maxObjectBytes {
		return s.errTooLarge()
	}
	return nil
}

// errStreamTooLarge signals the size cap was exceeded mid-stream.
type errStreamTooLarge struct{}

func (errStreamTooLarge) Error() string { return "upload exceeds maximum allowed object size" }

// limitErrReader enforces the cap on streams whose length is unknown up
// front (chunked TE / aws-chunked without a decoded-length header): after
// `max` payload bytes it probes the underlying stream — another byte means
// oversize (typed error), clean EOF means an exactly-at-cap upload passes.
// A plain io.LimitReader would be WRONG here twice over: truncation stores
// a corrupt object, and hard-failing at `max` would reject legal
// exactly-at-cap uploads because EOF-driven consumers always ask for one
// more read past the end.
type limitErrReader struct {
	r    io.Reader
	left int64
}

func (s *Server) limitReader(r io.Reader) io.Reader {
	if s.maxObjectBytes <= 0 {
		return r
	}
	return &limitErrReader{r: r, left: s.maxObjectBytes}
}

func (l *limitErrReader) Read(p []byte) (int, error) {
	if l.left <= 0 {
		// Allowance used up: one probing read decides between a legal
		// exact fit (underlying EOF) and an oversize stream.
		for {
			var probe [1]byte
			n, err := l.r.Read(probe[:])
			if n > 0 {
				return 0, errStreamTooLarge{}
			}
			if err == io.EOF {
				return 0, io.EOF
			}
			if err != nil {
				return 0, err
			}
			// n == 0, err == nil: underlying made no progress; retry.
		}
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	return n, err
}

// handlePutObject ingests a plain object write. Content-MD5 is verified by
// the tier layer WHILE streaming (pre-commit): on mismatch nothing is
// written and the previous object is untouched. Discovery background: the
// old code verified the hash AFTER the write and then deleted the whole
// object, so a failed overwrite lost the previous object too.
func (s *Server) handlePutObject(w http.ResponseWriter, r *http.Request, requestID, bucket, key string) {
	// Conditional PUT (optimistic locking): If-None-Match: * prevents overwriting existing keys;
	// If-Match: "<etag>" requires the current object's ETag to match before overwriting.
	if inm := strings.TrimSpace(r.Header.Get("If-None-Match")); inm == "*" {
		if _, err := s.tier.HeadObject(r.Context(), bucket, key); err == nil {
			writeError(w, r, &s3Err{
				status:  http.StatusPreconditionFailed,
				code:    "PreconditionFailed",
				message: "At least one of the pre-conditions you specified did not hold (If-None-Match: *).",
			}, requestID)
			return
		}
	}
	if im := strings.TrimSpace(r.Header.Get("If-Match")); im != "" {
		existing, err := s.tier.HeadObject(r.Context(), bucket, key)
		if err != nil || !etagMatches(im, existing.ETag) {
			writeError(w, r, &s3Err{
				status:  http.StatusPreconditionFailed,
				code:    "PreconditionFailed",
				message: "At least one of the pre-conditions you specified did not hold (If-Match).",
			}, requestID)
			return
		}
	}
	var md5Hex string
	if raw := r.Header.Get("Content-MD5"); raw != "" {
		// Content-MD5 is base64 of the 16-byte digest; the tier layer
		// compares hex-encoded digests.
		sum, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
		if err != nil {
			writeError(w, r, &s3Err{status: http.StatusBadRequest, code: "InvalidDigest", message: "The Content-MD5 you specified is not valid."}, requestID)
			return
		}
		md5Hex = hex.EncodeToString(sum)
	}

	// aws-chunked (STREAMING-* checksum) uploads carry the object inside a
	// framing layer; decode it before storage. The tier is given size=-1
	// even when x-amz-decoded-content-length is known: a known size makes
	// pools ingest via io.CopyN, which DISCARDS the error of the Read that
	// completes the count — silently swallowing a trailing checksum
	// verdict (see chunked.go). Unknown length forces EOF-driven io.Copy,
	// so the trailer verification error always propagates.
	body := io.Reader(r.Body)
	size := r.ContentLength
	if awsChunkedRequest(r) {
		expected := decodedLenOr(r, -1)
		if cerr := s.checkUploadSize(expected); cerr != nil {
			writeError(w, r, cerr, requestID)
			return
		}
		// The limit reader sits OUTSIDE the decoder so it counts decoded
		// payload bytes, not framing overhead.
		body = s.limitReader(newAWSChunkedReader(r.Body, expected))
		size = -1
	} else {
		if cerr := s.checkUploadSize(r.ContentLength); cerr != nil {
			writeError(w, r, cerr, requestID)
			return
		}
		verified, hasSHA256, serr := wrapPayloadSHA256(r, r.Body)
		if serr != nil {
			writeError(w, r, serr, requestID)
			return
		}
		if hasSHA256 {
			// Force EOF-driven io.Copy so sha256VerifyReader checks the
			// digest before PutObject commits.
			size = -1
		}
		body = s.limitReader(verified)
	}

	e, err := s.tier.PutObject(r.Context(), bucket, key, body, size, tier.PutOpts{
		ContentType:  contentTypeOf(r),
		MD5Hex:       md5Hex,
		Metadata:     userMetadata(r),
		StorageClass: r.Header.Get("x-amz-storage-class"),
		IfMatch:      strings.TrimSpace(r.Header.Get("If-Match")),
		IfNoneMatch:  strings.TrimSpace(r.Header.Get("If-None-Match")),
	})
	if err != nil {
		if errors.Is(err, tier.ErrPreconditionFailed) {
			writeError(w, r, &s3Err{
				status:  http.StatusPreconditionFailed,
				code:    "PreconditionFailed",
				message: "At least one of the pre-conditions you specified did not hold.",
			}, requestID)
			return
		}
		if errors.Is(err, tier.ErrBadDigest) {
			writeError(w, r, &s3Err{status: http.StatusBadRequest, code: "BadDigest", message: "The Content-MD5 you specified did not match what we received."}, requestID)
			return
		}
		var shaErr errSHA256Mismatch
		if errors.As(err, &shaErr) {
			writeError(w, r, &s3Err{status: http.StatusBadRequest, code: "XAmzContentSHA256Mismatch", message: "The provided 'x-amz-content-sha256' header does not match what was computed."}, requestID)
			return
		}
		var cm *checksumMismatch
		if errors.As(err, &cm) {
			writeError(w, r, &s3Err{status: http.StatusBadRequest, code: "BadDigest", message: "The " + strings.ToUpper(cm.algo) + " you specified did not match what we received."}, requestID)
			return
		}
		var st errStreamTooLarge
		if errors.As(err, &st) {
			writeError(w, r, s.errTooLarge(), requestID)
			return
		}
		writeError(w, r, fmtErr("%v", err), requestID)
		return
	}
	s.emitObjectEvent("s3:ObjectCreated:Put", bucket, key, e.ETag, e.Size)
	w.Header().Set("ETag", e.ETag)
	w.WriteHeader(http.StatusOK)
}

// hashTee passes through the body while hashing it. Still used by
// multipart part uploads (per-part MD5 for the composite etag); the plain
// PUT path stopped using it once digest verification moved into the tier
// layer (pre-commit, see handlePutObject).
type hashTee struct {
	r io.Reader
	h hash.Hash
}

func (t *hashTee) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if n > 0 {
		t.h.Write(p[:n])
	}
	return n, err
}

// contentTypeOf normalizes an absent Content-Type header to
// application/octet-stream, matching S3's default.
func contentTypeOf(r *http.Request) string {
	if ct := r.Header.Get("Content-Type"); ct != "" {
		return ct
	}
	return "application/octet-stream"
}

// userMetadata extracts x-amz-meta-* headers from a request.
func userMetadata(r *http.Request) map[string]string {
	var meta map[string]string
	for k, v := range r.Header {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-amz-meta-") && len(v) > 0 {
			if meta == nil {
				meta = make(map[string]string)
			}
			meta[strings.TrimPrefix(lk, "x-amz-meta-")] = v[0]
		}
	}
	return meta
}

// handleCopyObject implements PUT with x-amz-copy-source. With the
// content-addressed tier this is a mapping insert: the destination key
// references the source's content id, so NO bytes are copied at all. The
// tier fallback (stream through hot) is unnecessary; CopyObject is the
// zero-copy path by construction.
func (s *Server) handleCopyObject(w http.ResponseWriter, r *http.Request, requestID, ak, bucket, key string) {
	src := r.Header.Get("x-amz-copy-source")
	srcBucket, srcKey, ok := parseCopySource(src)
	if !ok {
		writeError(w, r, &s3Err{status: http.StatusBadRequest, code: "InvalidArgument", message: "Invalid copy source."}, requestID)
		return
	}
	// Enforce read permission on the copy source before probing or reading it.
	if perr := s.checkCredPolicy(ak, http.MethodGet, srcBucket, srcKey); perr != nil {
		writeError(w, r, perr, requestID)
		return
	}
	// Self-copy (srcBucket/srcKey == dst) is a no-op mapping insert: same
	// content id, no double refcount (see tier.CopyObject; rclone's copy
	// of an object onto itself hits this path).
	// A missing source BUCKET is NoSuchBucket, not NoSuchKey (the tier
	// would report the latter for an absent source row). Discovery
	// background: 2026-08 review.
	if err := s.tier.HeadBucket(r.Context(), srcBucket); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, r, errNotFoundBucket(srcBucket), requestID)
			return
		}
		writeError(w, r, fmtErr("%v", err), requestID)
		return
	}

	e, err := s.tier.CopyObject(r.Context(), bucket, key, srcBucket, srcKey)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, r, errNotFoundKey(srcBucket, srcKey), requestID)
			return
		}
		writeError(w, r, fmtErr("%v", err), requestID)
		return
	}
	var copyRes struct {
		XMLName      xml.Name `xml:"CopyObjectResult"`
		Xmlns        string   `xml:"xmlns,attr"`
		ETag         string   `xml:"ETag"`
		LastModified string   `xml:"LastModified"`
	}
	copyRes.Xmlns = s3Namespace
	copyRes.ETag = e.ETag
	copyRes.LastModified = e.LastModified.UTC().Format(time.RFC3339)
	s.emitObjectEvent("s3:ObjectCreated:Copy", bucket, key, e.ETag, e.Size)
	writeXML(w, http.StatusOK, requestID, copyRes)
}

// parseCopySource splits "/bucket/key[?versionId=...]" into bucket+key.
func parseCopySource(src string) (bucket, key string, ok bool) {
	src = strings.TrimPrefix(src, "/")
	if i := strings.Index(src, "?"); i >= 0 {
		src = src[:i] // drop versionId/other query params — versioning is off
	}
	b, rest, found := strings.Cut(src, "/")
	if !found || b == "" || rest == "" {
		return "", "", false
	}
	// The source is URL-encoded by most SDKs (aws-cli sends the raw key).
	// Use PathUnescape so literal '+' in object keys is preserved.
	if dec, err := url.PathUnescape(rest); err == nil && dec != "" {
		rest = dec
	}
	return b, rest, true
}
