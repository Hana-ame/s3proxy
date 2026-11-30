// Package s3store implements the Store interface against any
// S3-compatible endpoint (AWS S3, Cloudflare R2, MinIO, ...). One instance
// per configured pool; the tier layer can drive several of them.
//
// Two addressing modes, chosen by whether the pool config sets "bucket":
//
//   - prefix mode (bucket set): every frontend bucket is stored inside the
//     single configured remote bucket, keyed "<frontbucket>/<key>". This is
//     the default for providers like R2 with limited bucket quotas.
//   - per-bucket mode (bucket empty): the remote bucket name equals the
//     frontend bucket name.
package s3store

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	smithy "github.com/aws/smithy-go"

	"s3proxy/internal/store"
)

// Config describes one remote S3 pool.
type Config struct {
	Endpoint string // e.g. https://minio.internal:9000 or https://<acct>.r2.cloudflarestorage.com
	Region   string // "us-east-1", "auto", ...
	Bucket   string // prefix-mode bucket; empty = per-bucket mode
	AK       string
	SK       string
	// Insecure skips TLS verification; use only for internal plain-HTTP
	// endpoints or self-signed MinIO certs.
	Insecure bool
	// Timeout bounds each individual remote request.
	Timeout time.Duration
}

// Store is one S3-compatible pool.
type Store struct {
	name string
	cfg  Config
	cli  *s3.Client
	hc   *http.Client
}

// New builds the client. HTTP client is shared per store so connection
// pooling works across concurrent tier operations.
func New(name string, cfg Config) (*Store, error) {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Minute
	}
	if cfg.Region == "" {
		// The AWS SDK refuses to resolve any endpoint (even with
		// BaseEndpoint set) for an empty region: "A region must be set
		// when sending requests to S3". The s3-proxy config validator
		// rejects empty regions outright (R2 needs the literal "auto"),
		// so this default is only a safety net for programmatic users of
		// this package, for whom us-east-1 is the correct AWS default.
		// Discovery background: 2026-08 review — the pool config
		// validator required ak/sk/bucket but not region, and the empty
		// value reached aws.Config verbatim.
		cfg.Region = "us-east-1"
	}
	hc := &http.Client{
		Timeout: cfg.Timeout,
		Transport: &http.Transport{
			MaxIdleConns:        64,
			MaxIdleConnsPerHost: 16,
			IdleConnTimeout:     90 * time.Second,
			DisableCompression:  true,
			// TLSClientConfig set only when Insecure, to keep the
			// transport zero-config otherwise.
		},
	}
	if cfg.Insecure {
		t, ok := hc.Transport.(*http.Transport)
		if ok {
			t.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // explicit opt-in via config
		}
	}
	awsCfg := aws.Config{
		Region:      cfg.Region,
		Credentials: aws.NewCredentialsCache(credentials.NewStaticCredentialsProvider(cfg.AK, cfg.SK, "")),
		HTTPClient:  hc,
	}
	cli := s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		if cfg.Endpoint != "" {
			o.BaseEndpoint = aws.String(cfg.Endpoint)
			// Path-style addressing is required by MinIO and R2; AWS S3
			// accepts it too. Virtual-host mode would also require the
			// hostname to match the bucket, which breaks prefix mode.
			o.UsePathStyle = true
		}
	})
	return &Store{name: name, cfg: cfg, cli: cli, hc: hc}, nil
}

func (s *Store) Name() string { return s.name }

func (s *Store) Close() error {
	s.hc.CloseIdleConnections()
	return nil
}

// splitKey maps a plugin key "bucket/key" (or "bucket") to the physical
// remote bucket + key.
func (s *Store) splitKey(key string) (bucket string, objKey string) {
	if s.cfg.Bucket != "" {
		return s.cfg.Bucket, key
	}
	b, rest, _ := strings.Cut(key, "/")
	return b, rest
}

// mapErr converts an aws-sdk error into store.ErrNotFound when the remote
// reports 404 (NoSuchKey / NoSuchBucket / plain 404 from HeadObject), so the
// tier read-through probing treats it as a miss rather than a failure.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "404", "NoSuchKey", "NoSuchBucket", "NotFound":
			return store.ErrNotFound
		}
	}
	return err
}

func s3Ext(key, contentType string) string {
	if !store.IsContentID(key) {
		return ""
	}
	return store.ExtForContentType(contentType)
}

func (s *Store) findExtVariant(ctx context.Context, bareKey string) string {
	// Raw S3 list to find bareKey.<ext> without going through our stripping List.
	bucket := s.remoteBucketForPrefix(bareKey)
	if bucket == "" {
		bucket, _ = s.splitKey(bareKey)
	}
	out, err := s.cli.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
		Bucket:  aws.String(bucket),
		Prefix:  aws.String(bareKey),
		MaxKeys: aws.Int32(10),
	})
	if err != nil {
		return ""
	}
	for _, obj := range out.Contents {
		if obj.Key != nil && strings.HasPrefix(*obj.Key, bareKey+".") {
			return *obj.Key
		}
	}
	return ""
}

func (s *Store) Put(ctx context.Context, key string, r io.Reader, size int64, contentType string, opts store.PutOptions) (store.ObjectInfo, error) {
	if ext := s3Ext(key, contentType); ext != "" {
		key += ext
	}
	bucket, objKey := s.splitKey(key)
	if objKey == "" {
		return store.ObjectInfo{}, fmt.Errorf("s3store: key %q has no object part", key)
	}
	in := &s3.PutObjectInput{
		Bucket:   aws.String(bucket),
		Key:      aws.String(objKey),
		Body:     r,
		Metadata: opts.RequestedMetadata,
	}
	// size<0 = stream of unknown length (chunked client upload). The SDK
	// then uses chunked transfer encoding; a ContentLength of -1 must not
	// be sent, and the real size is counted as the bytes flow out so the
	// index never records -1. Discovery background: 2026-08 review — the
	// tier records info.Size verbatim, so a chunked PUT against an s3 hot
	// pool corrupted the resource row with Size=-1 (list/range/quota math
	// all break); the local pool recomputed the size itself, hiding the
	// bug in every local-hot deployment.
	actualSize := size
	var counting *countingReader
	if size < 0 {
		counting = &countingReader{r: r}
		in.ContentLength = nil
		in.Body = counting
	} else {
		in.ContentLength = aws.Int64(size)
	}
	if contentType != "" {
		in.ContentType = aws.String(contentType)
	}
	if opts.StorageClass != "" {
		in.StorageClass = types.StorageClass(opts.StorageClass)
	}
	// The v2 SDK computes a CRC32 checksum by default; do not set one
	// explicitly so we stay compatible with backends that only accept the
	// SDK default (MinIO, R2, AWS all accept it).
	out, err := s.cli.PutObject(ctx, in)
	if err != nil {
		return store.ObjectInfo{}, err
	}
	if counting != nil {
		actualSize = counting.n
	}
	etag := ""
	if out.ETag != nil {
		etag = *out.ETag
	}
	return store.ObjectInfo{
		Key:          key,
		Size:         actualSize,
		ETag:         etag,
		ContentType:  contentType,
		LastModified: time.Now(),
		StorageClass: orDefault(opts.StorageClass, "STANDARD"),
	}, nil
}

// countingReader counts the bytes read from the wrapped stream (used to
// recover the true object size of an unknown-length upload).
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func (s *Store) Get(ctx context.Context, key string, rng store.Range) (store.GetResult, error) {
	bucket, objKey := s.splitKey(key)
	in := &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String(objKey)}
	// Only send a Range header for actual partial reads. A full read
	// ({0,-1}) used to be sent as "bytes=0-", which real S3/MinIO/R2
	// answer with 416 RequestedRangeNotSatisfiable on 0-byte objects —
	// an empty object migrated to a cold s3 pool became permanently
	// unreadable (500). Discovery background: 2026-08 review — the local
	// test double and memS3 fake tolerated "bytes=0-" on empty bodies,
	// so no test caught it.
	if rng.Start > 0 || rng.End >= 0 {
		// AWS range format "bytes=start-end"; open-ended range (End<0)
		// becomes "bytes=start-".
		rs := "bytes=" + strconv.FormatInt(rng.Start, 10) + "-"
		if rng.End >= 0 {
			rs += strconv.FormatInt(rng.End, 10)
		}
		in.Range = aws.String(rs)
	}
	out, err := s.cli.GetObject(ctx, in)
	if err != nil && store.IsContentID(key) && mapErr(err) == store.ErrNotFound {
		if rawKey := s.findExtVariant(ctx, key); rawKey != "" {
			bucket, objKey = s.splitKey(rawKey)
			in.Bucket = aws.String(bucket)
			in.Key = aws.String(objKey)
			out, err = s.cli.GetObject(ctx, in)
			key = rawKey
		}
	}
	if err != nil {
		return store.GetResult{}, mapErr(err)
	}
	info := store.ObjectInfo{
		Key:         key,
		Size:        deref(out.ContentLength, 0),
		ETag:        derefStr(out.ETag),
		ContentType: derefStr(out.ContentType),
		// LastModified absent on some backends for ranged reads? It is
		// always present on GetObject; keep zero value fallback safe.
		StorageClass: "STANDARD",
	}
	if out.LastModified != nil {
		info.LastModified = *out.LastModified
	}
	if out.StorageClass != "" {
		info.StorageClass = string(out.StorageClass)
	}
	span := store.Range{Start: 0, End: info.Size - 1}
	if cr := derefStr(out.ContentRange); cr != "" {
		// "bytes 0-4/10" → resolved span of a ranged read.
		if st, en, ok := parseContentRange(cr); ok {
			span = store.Range{Start: st, End: en}
		}
	}
	return store.GetResult{Body: out.Body, Info: info, Span: span}, nil
}

// parseContentRange parses "bytes 0-4/10" into inclusive span 0..4.
func parseContentRange(cr string) (start, end int64, ok bool) {
	rest, found := strings.CutPrefix(cr, "bytes ")
	if !found {
		return 0, 0, false
	}
	span, _, found := strings.Cut(rest, "/")
	if !found {
		return 0, 0, false
	}
	se := strings.SplitN(span, "-", 2)
	if len(se) != 2 {
		return 0, 0, false
	}
	st, err1 := strconv.ParseInt(se[0], 10, 64)
	en, err2 := strconv.ParseInt(se[1], 10, 64)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return st, en, true
}

func (s *Store) Head(ctx context.Context, key string) (store.ObjectInfo, error) {
	bucket, objKey := s.splitKey(key)
	out, err := s.cli.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String(objKey)})
	if err != nil && store.IsContentID(key) && mapErr(err) == store.ErrNotFound {
		// Bare id not found; look for id.<ext> variant via raw S3 list (bypass
		// our List's bare-id stripping, which would hide the extension).
		if rawKey := s.findExtVariant(ctx, key); rawKey != "" {
			bucket, objKey = s.splitKey(rawKey)
			out, err = s.cli.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String(objKey)})
			key = rawKey
		}
	}
	if err != nil {
		return store.ObjectInfo{}, mapErr(err)
	}
	info := store.ObjectInfo{
		Key:         key,
		Size:        deref(out.ContentLength, 0),
		ETag:        derefStr(out.ETag),
		ContentType: derefStr(out.ContentType),
	}
	if out.LastModified != nil {
		info.LastModified = *out.LastModified
	}
	if out.StorageClass != "" {
		info.StorageClass = string(out.StorageClass)
	}
	return info, nil
}

func (s *Store) Delete(ctx context.Context, key string) error {
	bucket, objKey := s.splitKey(key)
	if objKey == "" {
		return nil
	}
	_, err := s.cli.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bucket), Key: aws.String(objKey)})
	if err != nil && !(store.IsContentID(key) && mapErr(err) == store.ErrNotFound) {
		return mapErr(err)
	}
	// Also delete ext variant if it exists (migration case) via raw list.
	if store.IsContentID(key) {
		if rawKey := s.findExtVariant(ctx, key); rawKey != "" {
			bkt, okey := s.splitKey(rawKey)
			s.cli.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bkt), Key: aws.String(okey)})
		}
	}
	return mapErr(err)
}

func (s *Store) List(ctx context.Context, keyPrefix string, startAfter string, maxKeys int) (store.ListOutput, error) {
	// Strip extension for callers that list bare ids (tier rebuild).
	// We keep the raw List, then normalize content-id keys back to bare.
	if maxKeys <= 0 || maxKeys > 1000 {
		maxKeys = 1000
	}
	in := &s3.ListObjectsV2Input{
		Bucket:  aws.String(s.remoteBucketForPrefix(keyPrefix)),
		Prefix:  aws.String(keyPrefix),
		MaxKeys: aws.Int32(int32(maxKeys)),
	}
	if startAfter != "" {
		in.ContinuationToken = aws.String(startAfter)
	}
	out, err := s.cli.ListObjectsV2(ctx, in)
	if err != nil {
		return store.ListOutput{}, mapErr(err)
	}
	res := store.ListOutput{IsTruncated: out.IsTruncated != nil && *out.IsTruncated}
	if out.NextContinuationToken != nil {
		res.NextToken = *out.NextContinuationToken
	}
	for _, obj := range out.Contents {
		if obj.Key == nil {
			continue
		}
		k := *obj.Key
		// Normalize id.<ext> back to bare id for tier's logical view.
		if bare := strings.TrimSuffix(k, filepathExt(k)); bare != k && store.IsContentID(bare) {
			k = bare
		}
		info := store.ObjectInfo{
			Key:          k,
			Size:         deref(obj.Size, 0),
			ETag:         derefStr(obj.ETag),
			StorageClass: "STANDARD",
		}
		if obj.LastModified != nil {
			info.LastModified = *obj.LastModified
		}
		if obj.StorageClass != "" {
			info.StorageClass = string(obj.StorageClass)
		}
		res.Entries = append(res.Entries, info)
	}
	// Dedupe bare ids that appeared as both id and id.<ext> during migration window.
	seen := make(map[string]struct{}, len(res.Entries))
	deduped := res.Entries[:0]
	for _, e := range res.Entries {
		if _, ok := seen[e.Key]; ok {
			continue
		}
		seen[e.Key] = struct{}{}
		deduped = append(deduped, e)
	}
	res.Entries = deduped
	return res, nil
}

func filepathExt(k string) string {
	// Only treat the final dot-segment as extension for bare-id keys.
	if idx := strings.LastIndex(k, "."); idx >= 0 {
		return k[idx:]
	}
	return ""
}

// remoteBucketForPrefix derives the physical remote bucket used for a List
// of the given key prefix ("bucket/..."): prefix mode returns the configured
// bucket, per-bucket mode the leading segment of the prefix.
func (s *Store) remoteBucketForPrefix(keyPrefix string) string {
	if s.cfg.Bucket != "" {
		return s.cfg.Bucket
	}
	b, _, _ := strings.Cut(keyPrefix, "/")
	return b
}

// RemoveStaleTemps deletes staging leftovers ("tmp/<hex>") older than age.
// The tier streams content-hash writes to "tmp/<nonce>" (store.TmpPrefix),
// then either renames the key out to the content id or deletes it; an
// interruption between those steps leaves the key on the remote forever —
// it has no suffix to catch, and Rebuild skips the whole namespace. The
// local pool sweeps its own disk for the same leftovers; this is the S3
// counterpart, and it shares the shape gate (store.IsTierTmpName) so both
// backends reclaim exactly the same set of keys.
//
// Only the staging shapes are matched: a user bucket literally named "tmp"
// (in prefix mode it maps to this same "tmp/" prefix) must never have its
// real objects swept by age. Entries without a LastModified timestamp are
// kept (no age evidence = never delete).
func (s *Store) RemoveStaleTemps(age time.Duration) error {
	cutoff := time.Now().Add(-age)
	startAfter := ""
	for {
		pg, err := s.List(context.Background(), store.TmpPrefix, startAfter, 1000)
		if err != nil {
			// A bucket that was never EnsureBucket'ed lists as
			// ErrNotFound — nothing to sweep.
			if errors.Is(err, store.ErrNotFound) {
				return nil
			}
			return err
		}
		for _, it := range pg.Entries {
			if !store.IsTierTmpName(strings.TrimPrefix(it.Key, store.TmpPrefix)) {
				continue
			}
			if it.LastModified.IsZero() || it.LastModified.After(cutoff) {
				continue
			}
			// Not-found races with a concurrent delete are fine; any
			// other failure aborts the sweep (retried next tick).
			if err := s.Delete(context.Background(), it.Key); err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
		}
		if !pg.IsTruncated || pg.NextToken == "" {
			return nil
		}
		startAfter = pg.NextToken
	}
}

func (s *Store) EnsureBucket(ctx context.Context, bucket string) error {
	target := bucket
	if s.cfg.Bucket != "" {
		target = s.cfg.Bucket
	}
	if _, err := s.cli.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(target)}); err == nil {
		return nil
	}
	// NotFound (or any error like 403 with permission to create) — attempt
	// creation; if it already appeared concurrently, creation errors out
	// and we accept BucketAlreadyOwnedByYou.
	in := &s3.CreateBucketInput{Bucket: aws.String(target)}
	// AWS requires LocationConstraint for any region other than us-east-1;
	// MinIO ignores it, and providers that do NOT accept it must not
	// receive it: R2 (region "auto") answers InvalidLocationConstraint to an
	// unrecognized constraint and the bucket silently never gets created.
	// Discovery background: 2026-08 review — the constraint was sent
	// unconditionally with cfg.Region. New() guarantees a non-empty region
	// (defaulting empty to us-east-1), so the only special case left is
	// "auto".
	if s.cfg.Region != "auto" && s.cfg.Region != "us-east-1" {
		in.CreateBucketConfiguration = &types.CreateBucketConfiguration{
			LocationConstraint: types.BucketLocationConstraint(s.cfg.Region),
		}
	}
	_, err := s.cli.CreateBucket(ctx, in)
	if err != nil {
		var apiErr smithy.APIError
		if errors.As(err, &apiErr) && (apiErr.ErrorCode() == "BucketAlreadyOwnedByYou" || apiErr.ErrorCode() == "BucketAlreadyExists") {
			return nil
		}
		return err
	}
	return nil
}

func (s *Store) BucketExists(ctx context.Context, bucket string) (bool, error) {
	target := bucket
	if s.cfg.Bucket != "" {
		target = s.cfg.Bucket
	}
	_, err := s.cli.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(target)})
	if err != nil {
		if mapErr(err) == store.ErrNotFound {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func (s *Store) Buckets(ctx context.Context) ([]string, error) {
	if s.cfg.Bucket != "" {
		return []string{s.cfg.Bucket}, nil
	}
	out, err := s.cli.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil {
		return nil, err
	}
	var res []string
	for _, b := range out.Buckets {
		if b.Name != nil {
			res = append(res, *b.Name)
		}
	}
	return res, nil
}

// Rename renames an object within the same remote bucket. S3 has no server
// rename, so this is a CopyObject (same bucket, no data movement server-side)
// followed by a delete of the source. Used by the tier layer to finalize
// content-addressed writes (temporary key -> sha256 name).
func (s *Store) Rename(ctx context.Context, fromKey, toKey string) error {
	// Destination content ids gain an extension for ls readability.
	if store.IsContentID(toKey) {
		if h, err := s.Head(ctx, fromKey); err == nil {
			if ext := store.ExtForContentType(h.ContentType); ext != "" {
				toKey += ext
			}
		}
	}
	fromBucket, fromObj := s.splitKey(fromKey)
	toBucket, toObj := s.splitKey(toKey)
	if fromBucket != toBucket {
		return fmt.Errorf("s3store: rename across buckets %q -> %q", fromKey, toKey)
	}
	if fromObj == "" || toObj == "" {
		return fmt.Errorf("s3store: rename %q -> %q: missing object part", fromKey, toKey)
	}
	_, err := s.cli.CopyObject(ctx, &s3.CopyObjectInput{
		Bucket:     aws.String(toBucket),
		Key:        aws.String(toObj),
		CopySource: aws.String(fromBucket + "/" + fromObj),
	})
	if err != nil {
		return mapErr(err)
	}
	_, err = s.cli.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(fromBucket), Key: aws.String(fromObj)})
	return mapErr(err)
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func deref(p *int64, def int64) int64 {
	if p == nil {
		return def
	}
	return *p
}

var _ store.Store = (*Store)(nil)
var _ store.Renamer = (*Store)(nil)
