package gate

import (
	"bytes"
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

type postPolicyDoc struct {
	Expiration string            `json:"expiration"`
	Conditions []json.RawMessage `json:"conditions"`
}

// PostLengthRange carries the content-length-range bounds verified from a Presigned POST policy.
type PostLengthRange struct {
	HasRange bool
	Min      int64
	Max      int64
}

// VerifyPresignedPost validates SigV4 POST policy signature, expiration, bucket match,
// credential policy, and all policy conditions. Returns (ak, lengthRange, nil) on success.
func VerifyPresignedPost(
	auth Authorizer,
	creds map[string]string,
	now time.Time,
	bucket string,
	key string,
	fields map[string]string,
) (string, PostLengthRange, *DenyError) {
	var lr PostLengthRange
	if fields["x-amz-algorithm"] != AWSAlgorithm {
		return "", lr, &DenyError{Status: http.StatusForbidden, Code: "AccessDenied", Message: "Invalid or missing x-amz-algorithm."}
	}
	policyB64 := fields["policy"]
	sig := strings.ToLower(strings.TrimSpace(fields["x-amz-signature"]))
	credParts := strings.Split(fields["x-amz-credential"], "/")
	if policyB64 == "" || sig == "" || len(credParts) != 5 || credParts[4] != "aws4_request" {
		return "", lr, &DenyError{Status: http.StatusForbidden, Code: "AccessDenied", Message: "Missing or invalid policy, signature, or credential."}
	}
	ak, date, region, service := credParts[0], credParts[1], credParts[2], credParts[3]
	if service != "s3" {
		return "", lr, &DenyError{Status: http.StatusForbidden, Code: "AccessDenied", Message: "Invalid credential scope service."}
	}
	dateStr := fields["x-amz-date"]
	signingTime, err := time.Parse(ISO8601Basic, dateStr)
	if err != nil || date != signingTime.UTC().Format(YYYYMMDD) || now.Sub(signingTime) > time.Duration(MaxPresignExpires)*time.Second || signingTime.Sub(now) > TimeSkewWindow {
		return "", lr, &DenyError{Status: http.StatusForbidden, Code: "AccessDenied", Message: "Invalid or expired x-amz-date."}
	}
	sk, ok := creds[ak]
	if !ok {
		return "", lr, &DenyError{Status: http.StatusForbidden, Code: "InvalidAccessKeyId", Message: "The AWS Access Key Id you provided does not exist in our records."}
	}
	expectedSig := SignatureHex(sk, date, region, service, policyB64)
	if !hmac.Equal([]byte(sig), []byte(expectedSig)) {
		return "", lr, &DenyError{Status: http.StatusForbidden, Code: "SignatureDoesNotMatch", Message: "POST policy signature mismatch."}
	}

	rawPolicy, err := base64.StdEncoding.DecodeString(policyB64)
	if err != nil {
		return "", lr, &DenyError{Status: http.StatusBadRequest, Code: "InvalidPolicyDocument", Message: "Policy is not valid base64."}
	}
	var doc postPolicyDoc
	if err := json.Unmarshal(rawPolicy, &doc); err != nil {
		return "", lr, &DenyError{Status: http.StatusBadRequest, Code: "InvalidPolicyDocument", Message: "Policy is not valid JSON."}
	}
	exp, err := time.Parse(time.RFC3339, doc.Expiration)
	if err != nil || now.After(exp) {
		return "", lr, &DenyError{Status: http.StatusForbidden, Code: "AccessDenied", Message: "Invalid according to Policy: Policy expired."}
	}

	if submittedBucket, hasBucket := fields["bucket"]; hasBucket && submittedBucket != bucket {
		return "", lr, &DenyError{Status: http.StatusForbidden, Code: "AccessDenied", Message: "Invalid according to Policy: Bucket mismatch."}
	}

	if auth != nil {
		if perr := auth.CheckAccess(ak, http.MethodPut, bucket, key); perr != nil {
			return "", lr, perr
		}
	}

	fields["bucket"] = bucket
	fields["key"] = key
	lr, cerr := evalPostConditions(doc.Conditions, fields)
	if cerr != nil {
		return "", lr, cerr
	}
	return ak, lr, nil
}

func evalPostConditions(conditions []json.RawMessage, fields map[string]string) (PostLengthRange, *DenyError) {
	var lr PostLengthRange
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
				return lr, &DenyError{Status: http.StatusBadRequest, Code: "InvalidPolicyDocument", Message: "Invalid policy condition object."}
			}
			for k, want := range kv {
				lk := strings.ToLower(k)
				if fields[lk] != want {
					return lr, &DenyError{Status: http.StatusForbidden, Code: "AccessDenied", Message: "Invalid according to Policy: Policy Condition failed: " + k}
				}
				matched[lk] = true
			}
		case '[':
			var arr []any
			if err := json.Unmarshal(trimmed, &arr); err != nil || len(arr) != 3 {
				return lr, &DenyError{Status: http.StatusBadRequest, Code: "InvalidPolicyDocument", Message: "Invalid policy condition array."}
			}
			op, ok := arr[0].(string)
			if !ok {
				return lr, &DenyError{Status: http.StatusBadRequest, Code: "InvalidPolicyDocument", Message: "Invalid policy condition operator."}
			}
			switch strings.ToLower(op) {
			case "content-length-range":
				minF, ok1 := arr[1].(float64)
				maxF, ok2 := arr[2].(float64)
				if !ok1 || !ok2 || minF < 0 || maxF < minF {
					return lr, &DenyError{Status: http.StatusBadRequest, Code: "InvalidPolicyDocument", Message: "Invalid content-length-range."}
				}
				minB, maxB := int64(minF), int64(maxF)
				if !lr.HasRange {
					lr = PostLengthRange{HasRange: true, Min: minB, Max: maxB}
				} else {
					if minB > lr.Min {
						lr.Min = minB
					}
					if maxB < lr.Max {
						lr.Max = maxB
					}
					if lr.Min > lr.Max {
						return lr, &DenyError{Status: http.StatusBadRequest, Code: "InvalidPolicyDocument", Message: "Conflicting content-length-range conditions."}
					}
				}
			case "starts-with":
				fieldName, ok1 := arr[1].(string)
				prefix, ok2 := arr[2].(string)
				if !ok1 || !ok2 {
					return lr, &DenyError{Status: http.StatusBadRequest, Code: "InvalidPolicyDocument", Message: "Invalid starts-with condition."}
				}
				lk := strings.ToLower(strings.TrimPrefix(fieldName, "$"))
				actual := fields[lk]
				if !strings.HasPrefix(actual, prefix) {
					return lr, &DenyError{Status: http.StatusForbidden, Code: "AccessDenied", Message: "Invalid according to Policy: starts-with failed on " + fieldName}
				}
				matched[lk] = true
			case "eq":
				fieldName, ok1 := arr[1].(string)
				want, ok2 := arr[2].(string)
				if !ok1 || !ok2 {
					return lr, &DenyError{Status: http.StatusBadRequest, Code: "InvalidPolicyDocument", Message: "Invalid eq condition."}
				}
				lk := strings.ToLower(strings.TrimPrefix(fieldName, "$"))
				actual := fields[lk]
				if actual != want {
					return lr, &DenyError{Status: http.StatusForbidden, Code: "AccessDenied", Message: "Invalid according to Policy: eq failed on " + fieldName}
				}
				matched[lk] = true
			default:
				return lr, &DenyError{Status: http.StatusBadRequest, Code: "InvalidPolicyDocument", Message: "Unsupported policy condition operator: " + op}
			}
		default:
			return lr, &DenyError{Status: http.StatusBadRequest, Code: "InvalidPolicyDocument", Message: "Invalid policy condition."}
		}
	}

	if !matched["bucket"] {
		return lr, &DenyError{Status: http.StatusForbidden, Code: "AccessDenied", Message: "Invalid according to Policy: Policy Condition failed: bucket"}
	}

	for k := range fields {
		if k == "file" || k == "policy" || k == "x-amz-signature" || strings.HasPrefix(k, "x-ignore-") {
			continue
		}
		if !matched[k] {
			return lr, &DenyError{Status: http.StatusForbidden, Code: "AccessDenied", Message: "Invalid according to Policy: Extra input fields: " + k}
		}
	}

	return lr, nil
}
