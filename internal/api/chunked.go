package api

// aws-chunked request decoding ("STREAMING-*" upload format).
//
// Modern AWS SDKs (botocore >= 1.36, newer Java/JS CLIs) default to
// streaming CRC32 checksums over HTTPS: the PUT body is NOT the raw object,
// but aws-chunked framed bytes —
//
//	<hex-size>[;chunk-signature=...]\r\n <size bytes>\r\n ... 0[;...]\r\n
//	x-amz-checksum-crc32:<b64>\r\n \r\n
//
// with x-amz-decoded-content-length carrying the true object size. A proxy
// that ignores this stores the whole framed stream as object bytes.
// Discovery background: 2026-08 deployment smoke test through Cloudflare —
// boto3 against https:// used STREAMING-UNSIGNED-PAYLOAD-TRAILER while the
// earlier plain-http test had signed the plain body, so GET returned the
// literal "e\r\nhello...\r\n0\r\n..." framing as file contents.
//
// Chunk signatures (STREAMING-AWS4-HMAC-SHA256-PAYLOAD) are stripped but
// NOT verified: request auth is still enforced via the header signature,
// and transport integrity comes from TLS; per-chunk replay protection is
// the documented gap.

import (
	"bufio"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// awsChunkedRequest reports whether r's body is aws-chunked encoded: either
// the SigV4 payload hash says so explicitly, or the Content-Encoding lists
// the aws-chunked token (some SDKs use one, some the other).
func awsChunkedRequest(r *http.Request) bool {
	shaHdr := strings.TrimSpace(r.Header.Get("X-Amz-Content-Sha256"))
	if strings.HasPrefix(shaHdr, "STREAMING-") {
		return true
	}
	// If a concrete SHA-256 payload digest was provided (not STREAMING-*, not
	// UNSIGNED-PAYLOAD, not empty), never bypass WrapPayloadSHA256 via an
	// unsigned Content-Encoding: aws-chunked header.
	if shaHdr != "" && shaHdr != "UNSIGNED-PAYLOAD" {
		return false
	}
	for _, v := range r.Header.Values("Content-Encoding") {
		for _, tok := range strings.Split(v, ",") {
			if strings.TrimSpace(tok) == "aws-chunked" {
				return true
			}
		}
	}
	return false
}

// decodedContentLength extracts x-amz-decoded-content-length: the object
// size AFTER de-framing. The raw Content-Length of an aws-chunked request
// counts the framing overhead too, so handing it to the storage layer would
// store/truncate garbage.
func decodedContentLength(r *http.Request) (int64, bool) {
	v := r.Header.Get("x-amz-decoded-content-length")
	if v == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// decodedLenOr is decodedContentLength with a fallback for absent/invalid
// headers (stream stays length-agnostic; only trailer checks apply).
func decodedLenOr(r *http.Request, fallback int64) int64 {
	if n, ok := decodedContentLength(r); ok {
		return n
	}
	return fallback
}

type checksumMismatch struct{ algo string }

func (e *checksumMismatch) Error() string {
	return e.algo + " checksum did not match what we received"
}

const (
	maxLineLen     = 8 * 1024 // chunk headers / trailer lines are tiny by spec
	maxTrailerLine = 128      // defensive cap on trailer count
)

// newAWSChunkedReader wraps an aws-chunked body. Supported trailers are
// verified incrementally while streaming; a mismatch surfaces as
// *checksumMismatch (handlers map it to S3 BadDigest).
//
// IMPORTANT for callers: feed this reader to EOF (io.Copy), never with an
// exact byte count. io.CopyN DISCARDS the error of the Read that satisfies
// the count (`if written == n { return n, nil }`), which would silently
// swallow a trailing checksum verdict. That is why the handlers pass
// size=-1 to the tier for aws-chunked uploads even when
// x-amz-decoded-content-length is known. Discovery background: the first
// cut folded the verify error into the final payload Read and lost it to
// exactly that CopyN branch — tampered uploads returned 200.
//
// Length sanity is still enforced against x-amz-decoded-content-length:
// streams longer than declared fail immediately, shorter ones fail at the
// terminating chunk.
func newAWSChunkedReader(r io.Reader, expected int64) *awsChunkedReader {
	crcTable := crc32.MakeTable(crc32.Castagnoli)
	return &awsChunkedReader{
		br: bufio.NewReader(r),
		hashers: map[string]hash.Hash{
			"crc32":  crc32.New(crc32.MakeTable(crc32.IEEE)),
			"crc32c": crc32.New(crcTable),
			"sha1":   sha1.New(),
			"sha256": sha256.New(),
		},
		trailers: map[string]string{},
		expected: expected,
	}
}

// errOrEOF normalizes a nil finish error to io.EOF so the Read following
// the final payload byte reports clean end-of-stream.
func errOrEOF(err error) error {
	if err != nil {
		return err
	}
	return io.EOF
}

type awsChunkedReader struct {
	br        *bufio.Reader
	chunkLeft int64             // payload bytes remaining in current chunk
	inChunk   bool              // false = next Read starts at a chunk header
	finished  bool              // final 0-chunk + trailers consumed
	emitted   int64             // decoded payload bytes returned so far
	expected  int64             // decoded-content-length, -1 when absent
	trailers  map[string]string // lowercased name -> value
	hashers   map[string]hash.Hash
	err       error
}

func (c *awsChunkedReader) Read(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	for {
		// The eager-drain path finishes the stream mid-Read without
		// setting c.err, so finished must short-circuit here as well.
		if c.finished {
			c.err = io.EOF
			return 0, io.EOF
		}
		if !c.inChunk {
			size, err := c.readChunkHeader()
			if err != nil {
				c.err = err
				return 0, err
			}
			if size == 0 {
				err := c.finish()
				c.err = errOrEOF(err)
				return 0, c.err
			}
			c.chunkLeft = size
			c.inChunk = true
		}

		want := int64(len(p))
		if want > c.chunkLeft {
			want = c.chunkLeft
		}
		n, err := c.br.Read(p[:want])
		if n > 0 {
			for _, h := range c.hashers {
				h.Write(p[:n])
			}
			c.chunkLeft -= int64(n)
			c.emitted += int64(n)
			if c.chunkLeft == 0 {
				// Chunk payload complete; the CRLF after it belongs to
				// the framing and must be consumed before the next
				// chunk header.
				if err := c.expectCRLF(); err != nil {
					c.err = err
					return n, err
				}
				c.inChunk = false
			}
			if c.expected >= 0 && c.emitted > c.expected {
				err := errors.New("aws-chunked: data exceeds x-amz-decoded-content-length")
				c.err = err
				return n, err
			}
			return n, nil
		}
		if err != nil {
			c.err = err
			return 0, err
		}
		// n == 0, err == nil: underlying reader made no progress; retry.
	}
}

// readChunkHeader parses "<hex>[;chunk-signature=<hex>]\r\n". Returns 0 for
// the terminating chunk (its signature, like all others, is ignored).
func (c *awsChunkedReader) readChunkHeader() (int64, error) {
	line, err := c.readLine()
	if err != nil {
		return 0, err
	}
	if i := strings.IndexByte(line, ';'); i >= 0 {
		line = line[:i]
	}
	size, err := strconv.ParseInt(strings.TrimSpace(line), 16, 64)
	if err != nil || size < 0 {
		return 0, fmt.Errorf("aws-chunked: bad chunk size %q", line)
	}
	return size, nil
}

// finish handles everything after the terminating 0-size chunk: trailer
// headers, the mandatory blank line, then checksum verification.
func (c *awsChunkedReader) finish() error {
	for i := 0; ; i++ {
		line, err := c.readLine()
		if err != nil {
			return err
		}
		if line == "" {
			break // blank line terminates the trailer section
		}
		if i >= maxTrailerLine {
			return errors.New("aws-chunked: too many trailer lines")
		}
		if k, v, ok := strings.Cut(line, ":"); ok {
			k = strings.ToLower(strings.TrimSpace(k))
			// Store under the bare algorithm name ("crc32") so verify()
			// can look hashers up directly.
			k = strings.TrimPrefix(k, "x-amz-checksum-")
			c.trailers[k] = strings.TrimSpace(v)
		}
	}
	c.finished = true
	if c.expected >= 0 && c.emitted < c.expected {
		return fmt.Errorf("aws-chunked: stream shorter than x-amz-decoded-content-length (%d < %d)", c.emitted, c.expected)
	}
	return c.verify()
}

func (c *awsChunkedReader) verify() error {
	for algo, want := range c.trailers {
		h, ok := c.hashers[algo]
		if !ok {
			continue // unknown algorithm: cannot verify (documented gap)
		}
		got := base64.StdEncoding.EncodeToString(h.Sum(nil))
		if got != want {
			return &checksumMismatch{algo: algo}
		}
	}
	return nil
}

func (c *awsChunkedReader) expectCRLF() error {
	var two [2]byte
	if _, err := io.ReadFull(c.br, two[:]); err != nil {
		return fmt.Errorf("aws-chunked: missing CRLF: %w", err)
	}
	if two[0] != '\r' || two[1] != '\n' {
		return errors.New("aws-chunked: bad chunk terminator")
	}
	return nil
}

// readLine reads one \r\n-terminated line with a hard length cap (chunk
// headers and trailer lines are tiny; a huge "line" means corrupt framing,
// and unbounded buffering would let a bad client balloon memory).
func (c *awsChunkedReader) readLine() (string, error) {
	var b strings.Builder
	for b.Len() <= maxLineLen {
		frag, err := c.br.ReadString('\n')
		b.WriteString(frag)
		if err != nil {
			if err == io.EOF {
				return "", errors.New("aws-chunked: truncated stream")
			}
			return "", err
		}
		s := b.String()
		if strings.HasSuffix(s, "\n") {
			return strings.TrimSuffix(s, "\r\n"), nil
		}
	}
	return "", errors.New("aws-chunked: line too long")
}
