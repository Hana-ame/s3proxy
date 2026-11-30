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

type postPolicyDoc struct {
	Expiration string            `json:"expiration"`
	Conditions []json.RawMessage `json:"conditions"`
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
	if err := s.tier.HeadBucket(r.Context(), bucket); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, r, errNotFoundBucket(bucket), requestID)
			return
		}
		writeError(w, r, fmtErr("%v", err), requestID)
		return
	}

	mr, err := r.MultipartReader()
	if err != nil {
		writeError(w, r, &s3Err{status: http.StatusBadRequest, code: "MalformedPOSTRequest", message: "Invalid multipart/form-data request."}, requestID)
		return
	}

	fields := make(map[string]string)
	var fileData []byte
	var fileName string
	var fileFound bool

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
			fileFound = true
			fileName = part.FileName()
			limited := s.limitReader(part)
			fileData, err = io.ReadAll(limited)
			part.Close()
			if err != nil {
				var st errStreamTooLarge
				if errors.As(err, &st) {
					writeError(w, r, s.errTooLarge(), requestID)
					return
				}
				writeError(w, r, fmtErr("%v", err), requestID)
				return
			}
			break // AWS S3 ignores fields after "file"
		}
		valBytes, err := io.ReadAll(io.LimitReader(part, 64*1024))
		part.Close()
		if err != nil {
			writeError(w, r, fmtErr("%v", err), requestID)
			return
		}
		fields[strings.ToLower(name)] = string(valBytes)
	}

	if !fileFound {
		writeError(w, r, &s3Err{status: http.StatusBadRequest, code: "InvalidArgument", message: "POST requires a file part."}, requestID)
		return
	}

	// Verify SigV4 POST policy fields
	if fields["x-amz-algorithm"] != awsAlgorithm {
		writeError(w, r, &s3Err{status: http.StatusForbidden, code: "AccessDenied", message: "Invalid or missing x-amz-algorithm."}, requestID)
		return
	}
	policyB64 := fields["policy"]
	sig := strings.ToLower(strings.TrimSpace(fields["x-amz-signature"]))
	credParts := strings.Split(fields["x-amz-credential"], "/")
	if policyB64 == "" || sig == "" || len(credParts) != 5 {
		writeError(w, r, &s3Err{status: http.StatusForbidden, code: "AccessDenied", message: "Missing policy, signature, or credential."}, requestID)
		return
	}
	ak, date, region, service := credParts[0], credParts[1], credParts[2], credParts[3]
	sk, ok := s.creds[ak]
	if !ok || service != "s3" {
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

	key := strings.ReplaceAll(fields["key"], "${filename}", fileName)
	key = strings.TrimPrefix(key, "/")
	if key == "" {
		writeError(w, r, &s3Err{status: http.StatusBadRequest, code: "InvalidArgument", message: "POST requires a non-empty key field."}, requestID)
		return
	}

	// Enforce credential policy (read-only / allowed_prefixes)
	if perr := s.checkCredPolicy(ak, http.MethodPut, bucket, key); perr != nil {
		writeError(w, r, perr, requestID)
		return
	}

	fields["bucket"] = bucket
	fields["key"] = key
	if cerr := evalPostConditions(doc.Conditions, fields, int64(len(fileData))); cerr != nil {
		writeError(w, r, cerr, requestID)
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

	e, err := s.tier.PutObject(r.Context(), bucket, key, bytes.NewReader(fileData), int64(len(fileData)), tier.PutOpts{
		ContentType:  ct,
		Metadata:     meta,
		StorageClass: fields["x-amz-storage-class"],
	})
	if err != nil {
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

func evalPostConditions(conditions []json.RawMessage, fields map[string]string, fileLen int64) *s3Err {
	for _, raw := range conditions {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			continue
		}
		if trimmed[0] == '{' {
			var kv map[string]string
			if err := json.Unmarshal(trimmed, &kv); err != nil {
				return &s3Err{status: http.StatusBadRequest, code: "InvalidPolicyDocument", message: "Invalid policy condition object."}
			}
			for k, want := range kv {
				if fields[strings.ToLower(k)] != want {
					return &s3Err{status: http.StatusForbidden, code: "AccessDenied", message: "Invalid according to Policy: Policy Condition failed: " + k}
				}
			}
			continue
		}
		if trimmed[0] == '[' {
			var arr []any
			if err := json.Unmarshal(trimmed, &arr); err != nil || len(arr) != 3 {
				return &s3Err{status: http.StatusBadRequest, code: "InvalidPolicyDocument", message: "Invalid policy condition array."}
			}
			op, _ := arr[0].(string)
			switch strings.ToLower(op) {
			case "content-length-range":
				minF, ok1 := arr[1].(float64)
				maxF, ok2 := arr[2].(float64)
				if !ok1 || !ok2 {
					return &s3Err{status: http.StatusBadRequest, code: "InvalidPolicyDocument", message: "Invalid content-length-range."}
				}
				if fileLen < int64(minF) || fileLen > int64(maxF) {
					return &s3Err{status: http.StatusBadRequest, code: "EntityTooLarge", message: "Your proposed upload violates content-length-range (" + strconv.FormatInt(fileLen, 10) + ")."}
				}
			case "starts-with":
				fieldName, _ := arr[1].(string)
				prefix, _ := arr[2].(string)
				actual := fields[strings.ToLower(strings.TrimPrefix(fieldName, "$"))]
				if !strings.HasPrefix(actual, prefix) {
					return &s3Err{status: http.StatusForbidden, code: "AccessDenied", message: "Invalid according to Policy: starts-with failed on " + fieldName}
				}
			case "eq":
				fieldName, _ := arr[1].(string)
				want, _ := arr[2].(string)
				actual := fields[strings.ToLower(strings.TrimPrefix(fieldName, "$"))]
				if actual != want {
					return &s3Err{status: http.StatusForbidden, code: "AccessDenied", message: "Invalid according to Policy: eq failed on " + fieldName}
				}
			}
		}
	}
	return nil
}

// Keep unused import check satisfied if multipart package is referenced cleanly
var _ *multipart.Reader
