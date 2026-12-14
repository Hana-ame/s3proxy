package gate

// SigV4 request verification for client requests. Supports both header-based
// Authorization and presigned-query signatures (browser download URLs),
// matching what AWS SDKs, rclone and s3cmd produce against a path-style
// endpoint.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	AWSAlgorithm    = "AWS4-HMAC-SHA256"
	UnsignedPayload = "UNSIGNED-PAYLOAD"
	ISO8601Basic    = "20060102T150405Z"
	YYYYMMDD        = "20060102"
	TimeSkewWindow  = 15 * time.Minute

	// MaxPresignExpires is the AWS maximum lifetime for a presigned URL
	// in seconds (7 days); URLs demanding more are rejected outright.
	MaxPresignExpires = 604800
)

// errSHA256Mismatch signals that the streamed request body's SHA-256 digest
// did not match the client-supplied X-Amz-Content-Sha256 header.
type ErrSHA256Mismatch struct{}

func (ErrSHA256Mismatch) Error() string {
	return "x-amz-content-sha256 mismatch"
}

type sha256VerifyReader struct {
	r        io.Reader
	h        hash.Hash
	expected string
	verified bool
}

func (v *sha256VerifyReader) Read(p []byte) (int, error) {
	n, err := v.r.Read(p)
	if n > 0 {
		v.h.Write(p[:n])
	}
	if err == io.EOF && !v.verified {
		v.verified = true
		got := hex.EncodeToString(v.h.Sum(nil))
		if !hmac.Equal([]byte(got), []byte(v.expected)) {
			return n, ErrSHA256Mismatch{}
		}
	}
	return n, err
}

// wrapPayloadSHA256 wraps body with a streaming SHA-256 verifier when the
// request carries a concrete X-Amz-Content-Sha256 digest (not UNSIGNED-PAYLOAD
// and not STREAMING-*). Returns (wrapped, true, nil) when verification is
// active so callers know to read until EOF.
func WrapPayloadSHA256(r *http.Request, body io.Reader) (io.Reader, bool, *DenyError) {
	hdr := strings.TrimSpace(r.Header.Get("X-Amz-Content-Sha256"))
	if hdr == "" {
		hdr = strings.TrimSpace(r.URL.Query().Get("X-Amz-Content-Sha256"))
	}
	if hdr == "" || hdr == UnsignedPayload || strings.HasPrefix(hdr, "STREAMING-") {
		return body, false, nil
	}
	expected := strings.ToLower(hdr)
	if len(expected) != 64 {
		return nil, false, &DenyError{
			Status:  http.StatusBadRequest,
			Code:    "XAmzContentSHA256Mismatch",
			Message: "The provided 'x-amz-content-sha256' header does not match what was computed.",
		}
	}
	if _, err := hex.DecodeString(expected); err != nil {
		return nil, false, &DenyError{
			Status:  http.StatusBadRequest,
			Code:    "XAmzContentSHA256Mismatch",
			Message: "The provided 'x-amz-content-sha256' header does not match what was computed.",
		}
	}
	return &sha256VerifyReader{r: body, h: sha256.New(), expected: expected}, true, nil
}

// verifySigV4 validates the SigV4 signature on r using the shared client
// credentials. It supports both header-based Authorization and presigned
// query signatures (used by browser download URLs). The returned access key
// id identifies the authenticated client.
func VerifySigV4(r *http.Request, creds map[string]string, now time.Time) (string, bool) {
	auth := r.Header.Get("Authorization")
	if auth != "" {
		return verifyHeaderSig(r, auth, creds, now)
	}
	if r.URL.Query().Get("X-Amz-Algorithm") != "" {
		return verifyQuerySig(r, creds, now)
	}
	return "", false
}

// claimedAK extracts the access key id a client claims in its Credential
// element (Authorization header or presigned query), regardless of whether
// the signature later verifies. verifySigV4 deliberately returns "" on every
// failure path, but for auth-failure logging the *claimed* identity is the
// interesting part: it separates unknown-key probes from bad signatures made
// with a real key id. Best-effort only — returns "" when nothing parsable.
func ClaimedAK(r *http.Request) string {
	cred := r.URL.Query().Get("X-Amz-Credential")
	if cred == "" {
		auth := r.Header.Get("Authorization")
		for _, kv := range strings.Split(strings.TrimPrefix(auth, AWSAlgorithm+" "), ",") {
			if k, v, ok := strings.Cut(kv, "="); ok && strings.TrimSpace(k) == "Credential" {
				cred = strings.TrimSpace(v)
				break
			}
		}
	}
	if credParts := strings.SplitN(cred, "/", 2); len(credParts) == 2 {
		return credParts[0]
	}
	return ""
}

// RequestSignedHeader reports whether target (case-insensitive) appears in the
// request's SigV4 SignedHeaders list (either Authorization header or query string).
func RequestSignedHeader(r *http.Request, target string) bool {
	want := strings.ToLower(strings.TrimSpace(target))
	if want == "" {
		return false
	}
	if auth := r.Header.Get("Authorization"); auth != "" {
		parts := strings.SplitN(auth, " ", 2)
		if len(parts) == 2 && parts[0] == AWSAlgorithm {
			for _, kv := range strings.Split(parts[1], ",") {
				kv = strings.TrimSpace(kv)
				if strings.HasPrefix(kv, "SignedHeaders=") {
					return hasSignedHeader(strings.TrimPrefix(kv, "SignedHeaders="), want)
				}
			}
		}
		return false
	}
	if sh := r.URL.Query().Get("X-Amz-SignedHeaders"); sh != "" {
		return hasSignedHeader(sh, want)
	}
	return false
}

func hasSignedHeader(signedHeaders, target string) bool {
	for _, h := range strings.Split(signedHeaders, ";") {
		if strings.ToLower(strings.TrimSpace(h)) == target {
			return true
		}
	}
	return false
}

func verifyHeaderSig(r *http.Request, auth string, creds map[string]string, now time.Time) (string, bool) {
	parts := strings.SplitN(auth, " ", 2)
	if len(parts) != 2 || parts[0] != AWSAlgorithm {
		return "", false
	}
	fields := map[string]string{}
	for _, kv := range strings.Split(parts[1], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			fields[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	credential := fields["Credential"]
	signature := fields["Signature"]
	signedHeaders := fields["SignedHeaders"]
	if credential == "" || signature == "" || signedHeaders == "" {
		return "", false
	}
	if !hasSignedHeader(signedHeaders, "host") {
		return "", false
	}
	credParts := strings.Split(credential, "/")
	if len(credParts) != 5 || credParts[3] != "s3" || credParts[4] != "aws4_request" {
		return "", false
	}
	ak, date, region, service := credParts[0], credParts[1], credParts[2], credParts[3]
	sk, ok := creds[ak]
	if !ok {
		return "", false
	}
	signingTime, ok := parseSigningTime(r.Header.Get("X-Amz-Date"))
	if !ok || absDur(now.Sub(signingTime)) > TimeSkewWindow || date != signingTime.UTC().Format(YYYYMMDD) {
		return "", false
	}

	canonicalHeaders, ok := buildCanonicalHeaders(r, signedHeaders)
	if !ok {
		return "", false
	}
	payloadHash := r.Header.Get("X-Amz-Content-Sha256")
	if payloadHash == "" {
		payloadHash = UnsignedPayload
	}
	canonical := strings.Join([]string{
		r.Method,
		canonicalURI(r.URL),
		canonicalQuery(r.URL),
		canonicalHeaders,
		strings.ToLower(signedHeaders),
		payloadHash,
	}, "\n")

	scope := strings.Join([]string{date, region, service, "aws4_request"}, "/")
	stringToSign := strings.Join([]string{
		AWSAlgorithm,
		signingTime.UTC().Format(ISO8601Basic),
		scope,
		hex.EncodeToString(sha256sum([]byte(canonical))),
	}, "\n")
	expected := SignatureHex(sk, date, region, service, stringToSign)
	if !hmac.Equal([]byte(expected), []byte(strings.ToLower(signature))) {
		return "", false
	}
	return ak, true
}

func verifyQuerySig(r *http.Request, creds map[string]string, now time.Time) (string, bool) {
	q := r.URL.Query()
	if q.Get("X-Amz-Algorithm") != AWSAlgorithm {
		return "", false
	}
	credential := q.Get("X-Amz-Credential")
	signature := q.Get("X-Amz-Signature")
	signedHeaders := q.Get("X-Amz-SignedHeaders")
	dateStr := q.Get("X-Amz-Date")
	expiresStr := q.Get("X-Amz-Expires")
	if credential == "" || signature == "" || signedHeaders == "" || dateStr == "" {
		return "", false
	}
	if !hasSignedHeader(signedHeaders, "host") {
		return "", false
	}
	credParts := strings.Split(credential, "/")
	if len(credParts) != 5 || credParts[3] != "s3" || credParts[4] != "aws4_request" {
		return "", false
	}
	ak, date, region, service := credParts[0], credParts[1], credParts[2], credParts[3]
	sk, ok := creds[ak]
	if !ok {
		return "", false
	}
	signingTime, err := time.Parse(ISO8601Basic, dateStr)
	if err != nil || date != signingTime.UTC().Format(YYYYMMDD) {
		return "", false
	}
	expires, err := strconv.ParseInt(expiresStr, 10, 64)
	if err != nil {
		return "", false
	}
	// AWS caps presigned-URL lifetime at 7 days (and demands >= 1s);
	// enforcing both server-side protects this endpoint from URLs that
	// the SDKs would never produce. Discovery background: 2026-08
	// review — verifyQuerySig accepted any expiry, so a hand-built URL
	// stayed valid "forever" (expiry = huge number), and expires=0
	// replayed as already-valid.
	if expires > MaxPresignExpires || expires < 1 {
		return "", false
	}
	if now.Before(signingTime.Add(-TimeSkewWindow)) || now.After(signingTime.Add(time.Duration(expires)*time.Second)) {
		return "", false
	}

	// Canonical query excludes X-Amz-Signature but includes every other
	// query parameter.
	canonical, err := canonicalQueryString(r.URL, "X-Amz-Signature")
	if err != nil {
		return "", false
	}
	canonicalHeaders, ok := buildCanonicalHeaders(r, signedHeaders)
	if !ok {
		return "", false
	}
	payloadHash := UnsignedPayload
	if v := q.Get("X-Amz-Content-Sha256"); v != "" {
		payloadHash = v
	}
	canonicalRequest := strings.Join([]string{
		r.Method,
		canonicalURI(r.URL),
		canonical,
		canonicalHeaders,
		strings.ToLower(signedHeaders),
		payloadHash,
	}, "\n")

	scope := strings.Join([]string{date, region, service, "aws4_request"}, "/")
	stringToSign := strings.Join([]string{
		AWSAlgorithm,
		signingTime.UTC().Format(ISO8601Basic),
		scope,
		hex.EncodeToString(sha256sum([]byte(canonicalRequest))),
	}, "\n")
	expected := SignatureHex(sk, date, region, service, stringToSign)
	if !hmac.Equal([]byte(expected), []byte(strings.ToLower(signature))) {
		return "", false
	}
	return ak, true
}

func parseSigningTime(v string) (time.Time, bool) {
	if t, err := time.Parse(ISO8601Basic, v); err == nil {
		return t, true
	}
	if t, err := http.ParseTime(v); err == nil {
		return t, true
	}
	return time.Time{}, false
}

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// trimAll implements AWS SigV4 Trimall: trims leading/trailing whitespace and
// collapses sequential spaces/tabs into a single space.
func trimAll(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// buildCanonicalHeaders renders the canonical header block for the headers
// listed in signedHeaders, reading values from the request.
func buildCanonicalHeaders(r *http.Request, signedHeaders string) (string, bool) {
	var b strings.Builder
	for _, rawName := range strings.Split(signedHeaders, ";") {
		name := strings.ToLower(strings.TrimSpace(rawName))
		if name == "" {
			continue
		}
		var values []string
		switch name {
		case "host":
			host := r.Host
			if host == "" {
				host = r.URL.Host
			}
			values = []string{trimAll(host)}
		case "content-length":
			// Go's server moves Content-Length out of r.Header into
			// r.ContentLength, but the signer may include it in the
			// signed headers.
			values = []string{strconv.FormatInt(r.ContentLength, 10)}
		default:
			h, ok := r.Header[http.CanonicalHeaderKey(name)]
			if !ok {
				return "", false
			}
			values = make([]string, len(h))
			for i, v := range h {
				values[i] = trimAll(v)
			}
		}
		b.WriteString(name)
		b.WriteString(":")
		b.WriteString(strings.Join(values, ","))
		b.WriteString("\n")
	}
	return b.String(), true
}

// canonicalURI returns the AWS-canonical form of the request path.
func canonicalURI(u *url.URL) string {
	p := u.EscapedPath()
	if p == "" {
		return "/"
	}
	return p
}

func canonicalQuery(u *url.URL) string {
	s, err := canonicalQueryString(u, "")
	if err != nil {
		return ""
	}
	return s
}

func canonicalQueryString(u *url.URL, exclude string) (string, error) {
	vals := u.Query()
	if exclude != "" {
		vals.Del(exclude)
	}
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vs := append([]string(nil), vals[k]...)
		sort.Strings(vs)
		for _, v := range vs {
			parts = append(parts, awsEncode(k)+"="+awsEncode(v))
		}
	}
	return strings.Join(parts, "&"), nil
}

// awsEncode percent-encodes per SigV4 rules: unreserved characters and ~ are
// left untouched, everything else becomes %XX.
func awsEncode(s string) string {
	const unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if strings.IndexByte(unreserved, c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func sha256sum(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

func SignatureHex(sk, date, region, service, stringToSign string) string {
	kDate := hmacSHA256([]byte("AWS4"+sk), []byte(date))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	return hex.EncodeToString(hmacSHA256(kSigning, []byte(stringToSign)))
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}
