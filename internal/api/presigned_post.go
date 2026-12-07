package api

import (
	"encoding/xml"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"

	"s3proxy/internal/gate"
	"s3proxy/internal/store"
	"s3proxy/internal/tier"
)

const maxPostFormFields = 64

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

type postRangeReader struct {
	r    io.Reader
	rng  gate.PostLengthRange
	read int64
}

func (p *postRangeReader) Read(buf []byte) (int, error) {
	if p.rng.HasRange && p.read >= p.rng.Max {
		var probe [1]byte
		for {
			n, err := p.r.Read(probe[:])
			if n > 0 {
				p.read += int64(n)
				return 0, errPostRangeTooLarge{got: p.read}
			}
			if err == io.EOF {
				if p.read < p.rng.Min {
					return 0, errPostRangeTooSmall{got: p.read}
				}
				return 0, io.EOF
			}
			if err != nil {
				return 0, err
			}
		}
	}
	if p.rng.HasRange {
		rem := p.rng.Max - p.read
		if int64(len(buf)) > rem {
			buf = buf[:rem]
		}
	}
	n, err := p.r.Read(buf)
	p.read += int64(n)
	if err == io.EOF && p.rng.HasRange && p.read < p.rng.Min {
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
			break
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

	_, lengthRange, derr := gate.VerifyPresignedPost(s.activeGate(), s.creds, s.now(), bucket, key, fields)
	if derr != nil {
		writeError(w, r, toS3Err(derr), requestID)
		return
	}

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
	if lengthRange.HasRange {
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
