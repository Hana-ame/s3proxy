# 2026-12-02 — `/healthz` 上报 no_auth、条件写入（If-Match/If-None-Match）、批量删除策略与载荷校验

> 对应补丁：`atlas-5repos-complete-bundle-v4` 中的 `s3proxy.patch`（10 个文件，+362 / −132）
> 本批**没有新增 Go 测试**（补丁只改了实现），因此下面的行为全部靠既有用例与本次补跑验证。

## 新增（Added）

### 1. `/healthz` 显式上报 `no_auth`

[`internal/api/api.go`](../internal/api/api.go) 新增 `SetNoAuth(bool)`，`/healthz` 响应从

```json
{"ok":true,"service":"s3-proxy"}
```

变为

```json
{"ok":true,"service":"s3-proxy","no_auth":false}
```

`no_auth` 由 `S3_NO_AUTH` 派生（`cmd/s3-proxy/main.go` 里 `true|1` 视作开启），与 `ATLAS_NO_AUTH` / `GITGW_NO_AUTH` / `PI_NO_AUTH` 口径一致。运维不必再翻配置判断"这个实例到底有没有鉴权"。

### 2. 条件写入（`If-Match` / `If-None-Match`）

[`internal/tier/tier.go`](../internal/tier/tier.go)：

* `PutOptions` 增加 `IfMatch` / `IfNoneMatch`；
* 新增 `ErrPreconditionFailed` 与 `etagMatches(list, etag)` —— 支持逗号分隔、带引号/不带引号、`*` 通配；
* 语义：`If-None-Match: *` 要求对象**不存在**；`IfMatch` 要求当前 ETag 命中，否则拒绝。

[`internal/api/objects.go`](../internal/api/objects.go) 把它翻译成 S3 语义的 **`412 PreconditionFailed`**，用于实现乐观并发（"只有我看到的那一版还能改"）。

### 3. 批量删除的凭据策略

新增 `checkBulkDeletePolicy(ak, bucket)`（[`internal/api/policy.go`](../internal/api/policy.go)）：

* `ReadOnly` 凭据 → 直接 `403 AccessDenied`（此前批量删除绕过了单对象删除的只读判定）；
* 配了 `allowed_prefixes` 的凭据 → 目标桶不在允许范围内同样 `403`；
* `no_auth` 或未配置凭据策略时跳过（保持既定语义）。

### 4. 请求载荷 SHA256 校验

[`internal/api/list.go`](../internal/api/list.go) 等写路径统一走 `wrapPayloadSHA256`：客户端带了 `x-amz-content-sha256` 就校验实际 body，不匹配返回 **`400 XAmzContentSHA256Mismatch`**（而不是等到内容入库后才发现不一致）。读取上限 2 MiB。

### 5. 响应头覆盖需鉴权

[`internal/api/objects.go`](../internal/api/objects.go)：带 `response-content-type` / `response-content-disposition` 的匿名 GET 现在要求凭据（`no_auth` 除外）。否则任何匿名请求都能改写返回的 `Content-Type`，把对象当 HTML 渲染出来（存储型 XSS 的经典入口）。

## 修复（Fixed）

* **`local` 存储的非副作用名还原**：新增 `stripKnownExtAndMeta()`，去掉 `.meta.json` 旁路后缀与已知内容类型扩展名后还原裸 content id。此前重建索引时会把 `abc123.jpg` 当成独立 id，导致同一份内容被算成两条记录。
* **CIDR 解析收敛**：新增 `mustParseCIDR()`，非法规则在加载期直接拒绝，不再每次请求静默跳过。

## 测试与验证

* `go build ./...`、`go vet ./...` 通过；`gofmt -l .` 无输出。
* `GOTOOLCHAIN=go1.26.8 go test -race -count=1 ./...` **全绿**（`internal/api` 3.4s、`internal/tier` 3.8s）。
* **补跑时发现并修掉一处补丁缺陷**：`/healthz` 加了 `no_auth` 字段，但 [`internal/api/upgrade_test.go`](../internal/api/upgrade_test.go) 的 `TestUpgradeHealthzIsUnauthenticated` 仍在比对旧整串 `{"ok":true,"service":"s3-proxy"}`，必然失败。
  已改为**按字段断言**：解析 JSON → 校验 `ok` / `service` → 要求 `no_auth` 字段存在且为 `false` → 保留原有的"不得泄露密钥"检查。
  比原来比对整串更稳：后续再加字段不会误伤，而"默认必须不是 no_auth"这条安全边界反而被钉得更死。

## 注意事项（Caveats）

* **条件写入只覆盖 `PutObject`**：`CopyObject` / 分片上传（multipart）尚未实现 `If-Match` 语义，并发覆盖在这两条路径上仍是"后写者赢"。
* **`etagMatches` 是字符串比较**：不解析弱 ETag（`W/"..."`）语义，带 `W/` 前缀的值按字面比较，会判不匹配。需要弱比较的客户端请先去掉前缀。
* **载荷校验只认 sha256**：`x-amz-content-sha256: STREAMING-*` 这类分块签名形态不在支持范围，会按普通 body 处理。
* **`no_auth` 常开等于放弃以上所有凭据类策略**：`checkBulkDeletePolicy` 在 `noAuth` 时直接放行，仅适用于 CI/自测。
