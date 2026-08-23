package api

// Regression test: the official aws-sdk-go-v2 S3 client must authenticate
// against this implementation.
//
// 发现背景:2026-08 chatto(Go SDK)从旧存储切换到本代理时启动失败,
// HeadBucket 403。本地复现证明签名实现本身兼容(SignedHeaders 含
// accept-encoding / amz-sdk-invocation-id / amz-sdk-request 等 SDK 特有
// 头,均需原样参与规范请求);真凶是中间的 Cloudflare 橙云代理改写了被
// 签名的 Accept-Encoding,导致源站重算签名必然不匹配——boto3 不签该头
// 所以不受影响。修复方式不是放宽签名校验(那会破坏 SigV4 语义),而是
// 让同机服务走回环直连、绕过会改写已签名头的代理层。WSL 上更早的
// "S3 Accept-Encoding fix proxy" 服务名表明前人踩过同类坑。
//
// 本测试用真实 aws-sdk-go-v2 client 走完整 HTTP 栈锁定该兼容性。

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"s3proxy/internal/store"
	"s3proxy/internal/tier"
)

func TestSDKGoV2HeadBucketCompat(t *testing.T) {
	hot := store.NewMem("hot")
	tr, err := tier.New([]store.Store{hot}, tier.Config{Hot: "hot"}, t.TempDir()+"/objects.json")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	srv, err := New(tr, testCreds(), "us-east-1", "", t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	doSigned(t, http.MethodPut, ts.URL+"/bkt", nil, nil).Body.Close()

	cfg, err := config.LoadDefaultConfig(context.Background(),
		config.WithRegion("us-east-1"),
		config.WithCredentialsProvider(aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: testAK, SecretAccessKey: testSK}, nil
		})))
	if err != nil {
		t.Fatal(err)
	}
	cl := s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(ts.URL)
		o.UsePathStyle = true
	})
	if _, err := cl.HeadBucket(context.Background(), &s3.HeadBucketInput{Bucket: aws.String("bkt")}); err != nil {
		t.Fatalf("aws-sdk-go-v2 HeadBucket must authenticate: %v", err)
	}
}
