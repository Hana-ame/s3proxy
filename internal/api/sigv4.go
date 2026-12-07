package api

import (
	"io"
	"net/http"
	"time"

	"s3proxy/internal/gate"
)

const (
	awsAlgorithm      = gate.AWSAlgorithm
	unsignedPayload   = gate.UnsignedPayload
	iso8601Basic      = gate.ISO8601Basic
	yyyymmdd          = gate.YYYYMMDD
	timeSkewWindow    = gate.TimeSkewWindow
	maxPresignExpires = gate.MaxPresignExpires
)

type errSHA256Mismatch = gate.ErrSHA256Mismatch

func wrapPayloadSHA256(r *http.Request, body io.Reader) (io.Reader, bool, *s3Err) {
	w, active, derr := gate.WrapPayloadSHA256(r, body)
	return w, active, toS3Err(derr)
}

func verifySigV4(r *http.Request, creds map[string]string, now time.Time) (string, bool) {
	return gate.VerifySigV4(r, creds, now)
}

func claimedAK(r *http.Request) string {
	return gate.ClaimedAK(r)
}

func signatureHex(sk, date, region, service, stringToSign string) string {
	return gate.SignatureHex(sk, date, region, service, stringToSign)
}
