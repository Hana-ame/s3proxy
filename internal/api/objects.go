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

	"s3proxy/internal/store"
	"s3proxy/internal/tier"
)

// serveObject dispatches one object-scoped request.
func (s *Server) serveObject(w http.ResponseWriter, r *http.Request, requestID, bucket, key string, q url.Values) {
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
		s.handleGetObject(w, r, requestID, bucket, key)
	case http.MethodHead:
		s.handleHeadObject(w, r, requestID, bucket, key)
	case http.MethodPut:
		switch {
		case q.Has("partNumber") && q.Has("uploadId"):
			s.handleUploadPart(w, r, requestID, bucket, key, q)
		case r.Header.Get("x-amz-copy-source") != "":
			s.handleCopyObject(w, r, requestID, bucket, key)
		default:
			s.handlePutObject(w, r, requestID, bucket, key)
		}
	case http.MethodDelete:
		if q.Has("uploadId") {
			// AbortMultipartUpload. A second abort of the same upload must
			// yield NoSuchUpload (404), not a silent 204.
			if err := s.uploads.abort(r.Context(), q.Get("uploadId")); err != nil {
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
		if err := s.tier.DeleteObject(r.Context(), bucket, key); err != nil {
			writeError(w, r, fmtErr("%v", err), requestID)
			return
		}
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

// parseRange parses an S3 Range header into a store.Range. Mirrors the
// s3-store implementation; sanity for start>=size is left to the backend's
// resolved span (which bounds-checkes against its own object size).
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
	if strings.TrimSpace(parts[0]) == "" {
		suffix, err := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
		if err != nil || suffix <= 0 {
			return store.Range{}, false, errors.New("invalid suffix range")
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
		return store.Range{}, false, errors.New("start beyond object size")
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
func writeObjectHeaders(w http.ResponseWriter, e *tier.Entry, size int64) {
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
	_ = size
}

func (s *Server) handleGetObject(w http.ResponseWriter, r *http.Request, requestID, bucket, key string) {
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
			writeObjectHeaders(w, &e, e.Size)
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
	res, _, err := s.tier.GetObject(r.Context(), bucket, key, rng)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, r, errNotFoundKey(bucket, key), requestID)
			return
		}
		writeError(w, r, fmtErr("%v", err), requestID)
		return
	}
	defer res.Body.Close()

	writeObjectHeaders(w, &e, e.Size)
	span := res.Span
	status := http.StatusOK
	if isRange && span.Start >= 0 && span.Start < e.Size {
		status = http.StatusPartialContent
		w.Header().Set("Content-Range", "bytes "+strconv.FormatInt(span.Start, 10)+"-"+strconv.FormatInt(span.End, 10)+"/"+strconv.FormatInt(e.Size, 10))
		w.Header().Set("Content-Length", strconv.FormatInt(span.End-span.Start+1, 10))
	} else {
		w.Header().Set("Content-Length", strconv.FormatInt(e.Size, 10))
	}
	// response-content-* overrides used by presigned downloads.
	if ct := r.URL.Query().Get("response-content-type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	if cd := r.URL.Query().Get("response-content-disposition"); cd != "" {
		w.Header().Set("Content-Disposition", cd)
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
			writeObjectHeaders(w, &e, e.Size)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		writeError(w, r, cerr, requestID)
		return
	}
	writeObjectHeaders(w, &e, e.Size)
	w.Header().Set("Content-Length", strconv.FormatInt(e.Size, 10))
	w.WriteHeader(http.StatusOK)
}

// handlePutObject ingests a plain object write. Content-MD5 is verified by
// the tier layer WHILE streaming (pre-commit): on mismatch nothing is
// written and the previous object is untouched. Discovery background: the
// old code verified the hash AFTER the write and then deleted the whole
// object, so a failed overwrite lost the previous object too.
func (s *Server) handlePutObject(w http.ResponseWriter, r *http.Request, requestID, bucket, key string) {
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

	e, err := s.tier.PutObject(r.Context(), bucket, key, r.Body, r.ContentLength, tier.PutOpts{
		ContentType:  contentTypeOf(r),
		MD5Hex:       md5Hex,
		Metadata:     userMetadata(r),
		StorageClass: r.Header.Get("x-amz-storage-class"),
	})
	if err != nil {
		if errors.Is(err, tier.ErrBadDigest) {
			writeError(w, r, &s3Err{status: http.StatusBadRequest, code: "BadDigest", message: "The Content-MD5 you specified did not match what we received."}, requestID)
			return
		}
		writeError(w, r, fmtErr("%v", err), requestID)
		return
	}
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
func (s *Server) handleCopyObject(w http.ResponseWriter, r *http.Request, requestID, bucket, key string) {
	src := r.Header.Get("x-amz-copy-source")
	srcBucket, srcKey, ok := parseCopySource(src)
	if !ok {
		writeError(w, r, &s3Err{status: http.StatusBadRequest, code: "InvalidArgument", message: "Invalid copy source."}, requestID)
		return
	}
	if srcBucket == bucket && srcKey == key {
		// S3 replaces the object with itself; rclone's copy of an object
		// onto itself hits this path. The mapping insert below is
		// idempotent in refcount terms: same content id, no double count.
	}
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
	if dec, err := url.QueryUnescape(rest); err == nil && dec != "" {
		rest = dec
	}
	return b, rest, true
}
