package api

import (
	"bytes"
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"
	"time"

	"s3proxy/internal/store"
	"s3proxy/internal/tier"
)

const maxPostFormFields = 64

type postPolicyDoc struct {
	Expiration string            `json:"expiration"`
	Conditions []json.RawMessage `json:"conditions"`
}

type postLengthRange struct {
	hasRange bool
	min      int64
	max      int64
}

type errPostRangeTooLarge struct {
	got int64
}

func (e errPostRangeTooLarge) Error() string {
	return "upload violates content-length-range (exceeds maximum)"
}

type errPostRangeTooSmall struct {
	got int64
}

func (e errPostRangeTooSmall) Error() string {
	return "upload violates content-length-range (below minimum)"
}

// postRangeReader enforces content-length-range while streaming without
// buffering the entire uploaded file in memory.
type postRangeReader struct {
	r    io.Reader
	rng  postLengthRange
	read int64
}

func (p *postRangeReader) Read(buf []byte) (int, error) {
	if p.rng.hasRange && p.read >= p.rng.max {
		var probe [1]byte
		for {
			n, err := p.r.Read(probe[:])
			if n > 0 {
				p.read += int64(n)
				return 0, errPostRangeTooLarge{got: p.read}
			}
			if err == io.EOF {
				if p.read < p.rng.min {
					return 0, errPostRangeTooSmall{got: p.read}
				}
				return 0, io.EOF
			}
			if err != nil {
				return 0, err
			}
		}
	}
	if p.rng.hasRange {
		rem := p.rng.max - p.read
		if int64(len(buf)) > rem {
			buf = buf[:rem]
		}
	}
	n, err := p.r.Read(buf)
	p.read += int64(n)
	if err == io.EOF && p.rng.hasRange && p.read < p.rng.min {
		return n, errPostRangeTooSmall{got: p.read}
	}
	return n, err
}

func isPresignedPostRequest(r *http.Request, bucket, key string) bool {
	if r.Method != http.MethodPost || bucket == "" || key != "" {
		return false
	}
	if r.URL.Query().Has("delete") {
		return false
	}
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	return strings.HasPrefix(ct, "multipart/form-data")
}

func (s *Server) handlePresignedPost(w http.ResponseWriter, r *http.Request, requestID, bucket string) {
	mr, err := r.MultipartReader()
	if err != nil {
		writeError(w, r, &s3Err{status: http.StatusBadRequest, code: "MalformedPOSTRequest", message: "Invalid multipart/form-data request."}, requestID)
		return
	}

	fields := make(map[string]string)
	var filePart *multipart.Part
	var fileName string
	fieldCount := 0

	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			writeError(w, r, &s3Err{status: http.StatusBadRequest, code: "MalformedPOSTRequest", message: err.Error()}, requestID)
			return
		}
		name := part.FormName()
		if name == "file" {
			filePart = part
			fileName = part.FileName()
			break // AWS S3 ignores fields after "file"; do not read body before auth/policy verification
		}
		fieldCount++
		if fieldCount > maxPostFormFields {
			part.Close()
			writeError(w, r, &s3Err{status: http.StatusBadRequest, code: "MalformedPOSTRequest", message: "Too many form fields in POST request."}, requestID)
			return
		}
		valBytes, err := io.ReadAll(io.LimitReader(part, 64*1024))
		part.Close()
		if err != nil {
			writeError(w, r, fmtErr("%v", err), requestID)
			return
		}
		fields[strings.ToLower(name)] = string(valBytes)
	}

	if filePart == nil {
		writeError(w, r, &s3Err{status: http.StatusBadRequest, code: "InvalidArgument", message: "POST requires a file part."}, requestID)
		return
	}
	defer filePart.Close()

	// Verify SigV4 POST policy fields before reading the file stream or probing buckets.
	if fields["x-amz-algorithm"] != awsAlgorithm {
		writeError(w, r, &s3Err{status: http.StatusForbidden, code: "AccessDenied", message: "Invalid or missing x-amz-algorithm."}, requestID)
		return
	}
	policyB64 := fields["policy"]
	sig := strings.ToLower(strings.TrimSpace(fields["x-amz-signature"]))
	credParts := strings.Split(fields["x-amz-credential"], "/")
	if policyB64 == "" || sig == "" || len(credParts) != 5 || credParts[4] != "aws4_request" {
		writeError(w, r, &s3Err{status: http.StatusForbidden, code: "AccessDenied", message: "Missing or invalid policy, signature, or credential."}, requestID)
		return
	}
	ak, date, region, service := credParts[0], credParts[1], credParts[2], credParts[3]
	if service != "s3" {
		writeError(w, r, &s3Err{status: http.StatusForbidden, code: "AccessDenied", message: "Invalid credential scope service."}, requestID)
		return
	}
	dateStr := fields["x-amz-date"]
	signingTime, err := time.Parse(iso8601Basic, dateStr)
	// Presigned POST lifetime is governed by policy.Expiration (up to 7 days), not header +/-15m skew
	if err != nil || date != signingTime.UTC().Format(yyyymmdd) || s.now().Sub(signingTime) > time.Duration(maxPresignExpires)*time.Second || signingTime.Sub(s.now()) > timeSkewWindow {
		writeError(w, r, &s3Err{status: http.StatusForbidden, code: "AccessDenied", message: "Invalid or expired x-amz-date."}, requestID)
		return
	}
	sk, ok := s.creds[ak]
	if !ok {
		writeError(w, r, &s3Err{status: http.StatusForbidden, code: "InvalidAccessKeyId", message: "The AWS Access Key Id you provided does not exist in our records."}, requestID)
		return
	}
	expectedSig := signatureHex(sk, date, region, service, policyB64)
	if !hmac.Equal([]byte(sig), []byte(expectedSig)) {
		writeError(w, r, &s3Err{status: http.StatusForbidden, code: "SignatureDoesNotMatch", message: "POST policy signature mismatch."}, requestID)
		return
	}

	rawPolicy, err := base64.StdEncoding.DecodeString(policyB64)
	if err != nil {
		writeError(w, r, &s3Err{status: http.StatusBadRequest, code: "InvalidPolicyDocument", message: "Policy is not valid base64."}, requestID)
		return
	}
	var doc postPolicyDoc
	if err := json.Unmarshal(rawPolicy, &doc); err != nil {
		writeError(w, r, &s3Err{status: http.StatusBadRequest, code: "InvalidPolicyDocument", message: "Policy is not valid JSON."}, requestID)
		return
	}
	exp, err := time.Parse(time.RFC3339, doc.Expiration)
	if err != nil || s.now().After(exp) {
		writeError(w, r, &s3Err{status: http.StatusForbidden, code: "AccessDenied", message: "Invalid according to Policy: Policy expired."}, requestID)
		return
	}

	if submittedBucket, hasBucket := fields["bucket"]; hasBucket && submittedBucket != bucket {
		writeError(w, r, &s3Err{status: http.StatusForbidden, code: "AccessDenied", message: "Invalid according to Policy: Bucket mismatch."}, requestID)
		return
	}

	key := strings.ReplaceAll(fields["key"], "${filename}", fileName)
	key = strings.TrimPrefix(key, "/")
	if key == "" || strings.ContainsRune(key, 0) {
		writeError(w, r, &s3Err{status: http.StatusBadRequest, code: "InvalidArgument", message: "POST requires a valid non-empty key field."}, requestID)
		return
	}
	for _, seg := range strings.Split(strings.ReplaceAll(key, "\\", "/"), "/") {
		if seg == ".." {
			writeError(w, r, &s3Err{status: http.StatusBadRequest, code: "InvalidArgument", message: "POST key must not contain parent directory segments."}, requestID)
			return
		}
	}

	// Enforce credential policy (read-only / allowed_prefixes)
	if perr := s.checkCredPolicy(ak, http.MethodPut, bucket, key); perr != nil {
		writeError(w, r, perr, requestID)
		return
	}

	fields["bucket"] = bucket
	fields["key"] = key
	lengthRange, cerr := evalPostConditions(doc.Conditions, fields)
	if cerr != nil {
		writeError(w, r, cerr, requestID)
		return
	}

	// Check bucket existence only after signature & policy verification.
	if err := s.tier.HeadBucket(r.Context(), bucket); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, r, errNotFoundBucket(bucket), requestID)
			return
		}
		writeError(w, r, fmtErr("%v", err), requestID)
		return
	}

	ct := fields["content-type"]
	if ct == "" {
		ct = "application/octet-stream"
	}
	meta := map[string]string{}
	for k, v := range fields {
		if strings.HasPrefix(k, "x-amz-meta-") {
			meta[strings.TrimPrefix(k, "x-amz-meta-")] = v
		}
	}

	var stream io.Reader = filePart
	if lengthRange.hasRange {
		stream = &postRangeReader{r: stream, rng: lengthRange}
	}
	stream = s.limitReader(stream)

	e, err := s.tier.PutObject(r.Context(), bucket, key, stream, -1, tier.PutOpts{
		ContentType:  ct,
		Metadata:     meta,
		StorageClass: fields["x-amz-storage-class"],
	})
	if err != nil {
		var rLarge errPostRangeTooLarge
		if errors.As(err, &rLarge) {
			writeError(w, r, &s3Err{status: http.StatusBadRequest, code: "EntityTooLarge", message: "Your proposed upload violates content-length-range (" + strconv.FormatInt(rLarge.got, 10) + ")."}, requestID)
			return
		}
		var rSmall errPostRangeTooSmall
		if errors.As(err, &rSmall) {
			writeError(w, r, &s3Err{status: http.StatusBadRequest, code: "EntityTooSmall", message: "Your proposed upload violates content-length-range (" + strconv.FormatInt(rSmall.got, 10) + ")."}, requestID)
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

	s.emitObjectEvent("s3:ObjectCreated:Post", bucket, key, e.ETag, e.Size)
	w.Header().Set("ETag", e.ETag)
	if fields["success_action_status"] == "201" {
		writeXML(w, http.StatusCreated, requestID, struct {
			XMLName xml.Name `xml:"PostResponse"`
			Bucket  string   `xml:"Bucket"`
			Key     string   `xml:"Key"`
			ETag    string   `xml:"ETag"`
		}{Bucket: bucket, Key: key, ETag: e.ETag})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func evalPostConditions(conditions []json.RawMessage, fields map[string]string) (postLengthRange, *s3Err) {
	var lr postLengthRange
	matched := make(map[string]bool)

	for _, raw := range conditions {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			continue
		}
		switch trimmed[0] {
		case '{':
			var kv map[string]string
			if err := json.Unmarshal(trimmed, &kv); err != nil {
				return lr, &s3Err{status: http.StatusBadRequest, code: "InvalidPolicyDocument", message: "Invalid policy condition object."}
			}
			for k, want := range kv {
				lk := strings.ToLower(k)
				if fields[lk] != want {
					return lr, &s3Err{status: http.StatusForbidden, code: "AccessDenied", message: "Invalid according to Policy: Policy Condition failed: " + k}
				}
				matched[lk] = true
			}
		case '[':
			var arr []any
			if err := json.Unmarshal(trimmed, &arr); err != nil || len(arr) != 3 {
				return lr, &s3Err{status: http.StatusBadRequest, code: "InvalidPolicyDocument", message: "Invalid policy condition array."}
			}
			op, ok := arr[0].(string)
			if !ok {
				return lr, &s3Err{status: http.StatusBadRequest, code: "InvalidPolicyDocument", message: "Invalid policy condition operator."}
			}
			switch strings.ToLower(op) {
			case "content-length-range":
				minF, ok1 := arr[1].(float64)
				maxF, ok2 := arr[2].(float64)
				if !ok1 || !ok2 || minF < 0 || maxF < minF {
					return lr, &s3Err{status: http.StatusBadRequest, code: "InvalidPolicyDocument", message: "Invalid content-length-range."}
				}
				minB, maxB := int64(minF), int64(maxF)
				if !lr.hasRange {
					lr = postLengthRange{hasRange: true, min: minB, max: maxB}
				} else {
					if minB > lr.min {
						lr.min = minB
					}
					if maxB < lr.max {
						lr.max = maxB
					}
					if lr.min > lr.max {
						return lr, &s3Err{status: http.StatusBadRequest, code: "InvalidPolicyDocument", message: "Conflicting content-length-range conditions."}
					}
				}
			case "starts-with":
				fieldName, ok1 := arr[1].(string)
				prefix, ok2 := arr[2].(string)
				if !ok1 || !ok2 {
					return lr, &s3Err{status: http.StatusBadRequest, code: "InvalidPolicyDocument", message: "Invalid starts-with condition."}
				}
				lk := strings.ToLower(strings.TrimPrefix(fieldName, "$"))
				actual := fields[lk]
				if !strings.HasPrefix(actual, prefix) {
					return lr, &s3Err{status: http.StatusForbidden, code: "AccessDenied", message: "Invalid according to Policy: starts-with failed on " + fieldName}
				}
				matched[lk] = true
			case "eq":
				fieldName, ok1 := arr[1].(string)
				want, ok2 := arr[2].(string)
				if !ok1 || !ok2 {
					return lr, &s3Err{status: http.StatusBadRequest, code: "InvalidPolicyDocument", message: "Invalid eq condition."}
				}
				lk := strings.ToLower(strings.TrimPrefix(fieldName, "$"))
				actual := fields[lk]
				if actual != want {
					return lr, &s3Err{status: http.StatusForbidden, code: "AccessDenied", message: "Invalid according to Policy: eq failed on " + fieldName}
				}
				matched[lk] = true
			default:
				return lr, &s3Err{status: http.StatusBadRequest, code: "InvalidPolicyDocument", message: "Unsupported policy condition operator: " + op}
			}
		default:
			return lr, &s3Err{status: http.StatusBadRequest, code: "InvalidPolicyDocument", message: "Invalid policy condition."}
		}
	}

	// Enforce that bucket was explicitly constrained by the policy.
	if !matched["bucket"] {
		return lr, &s3Err{status: http.StatusForbidden, code: "AccessDenied", message: "Invalid according to Policy: Policy Condition failed: bucket"}
	}

	// Every submitted form field (except file, policy, x-amz-signature, x-ignore-*)
	// must be covered by at least one policy condition.
	for k := range fields {
		if k == "file" || k == "policy" || k == "x-amz-signature" || strings.HasPrefix(k, "x-ignore-") {
			continue
		}
		if !matched[k] {
			return lr, &s3Err{status: http.StatusForbidden, code: "AccessDenied", message: "Invalid according to Policy: Extra input fields: " + k}
		}
	}

	return lr, nil
}
