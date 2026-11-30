# s3proxy — 分层去重 S3 兼容存储网关

**s3proxy**（主命令 `s3-proxy`）是一个使用 Go 编写、零 CGO 的 S3 兼容存储网关：前端提供完整 SigV4 S3 HTTP API，后端支持可插拔的本地与远程 S3 存储池，中间内置**热/冷自动分层**、**SHA-256 内容寻址去重**、**SQLite WAL 崩溃安全索引**以及可选的只读凭据、公开读桶与事件 Webhook。

* 所有写入先落**热池**（通常为本地磁盘），享受低延迟读写。

* 后台循环按最久未访问顺序，将空闲超过 `cold_after` 或超出 `max_hot_bytes` 配额的对象迁往一个或多个**冷池**（如 Cloudflare R2、MinIO、AWS S3 或其他本地池）。

* 开启 `promote_on_access` 时，冷对象读取会自动提升回热池（并发读取经 singleflight 合并为单次传输）。

## 架构与两层数据模型

```
                     S3 客户端（aws cli / rclone / 任意 SDK）
                                    │  SigV4
                                    ▼
                     ┌─────────────────────────────┐
                     │  internal/api  S3 HTTP 前端  │
                     │  对象 / 桶 / 列表 / 复制 / 分片 │
                     └──────────────┬──────────────┘
                                    ▼
                     ┌─────────────────────────────┐
                     │  internal/tier 分层与去重引擎 │
                     │  名字层 key→id + 内容层 id→池 │
                     │  SQLite WAL 索引 + 迁移循环  │
                     └──────┬──────────────┬───────┘
                            ▼              ▼
                  ┌──────────────┐  ┌──────────────┐
                  │ 热池 (local)  │  │ 冷池 (s3×N)   │
                  │  所有写入落点  │  │  迁移目标      │
                  └──────────────┘  └──────────────┘

```

* **名字层（`objects`）**：映射 `bucket/key` → 内容 `id`（SHA-256）及每 key 元数据，允许多个 key 引用同一内容 `id`。

* **内容层（`resources`）**：映射内容 `id` → 物理持有池、引用计数（`refcount`）、大小与 ETag；同一内容在全部池中至多保存一份物理字节。

* 池本身只按内容 `id` 存字节，因此远程 S3 冷池必须使用单一 `bucket` 的 prefix 模式（per-bucket 模式与全局去重冲突，启动校验会直接拒绝）。

## 组件一览

| 命令 | 源码路径 | 作用 | 
| ----- | ----- | ----- | 
| `s3-proxy` | `cmd/s3-proxy` | 主进程：对外提供 S3 HTTP/HTTPS API 与热/冷分层去重引擎 | 
| `s3-store` | `cmd/s3-store` | 独立本地存储池服务：将本地文件系统池暴露为 S3 端点，用于跨机器部署存储池 | 
| `s3-admin` | `cmd/s3-admin` | 运维控制 CLI：直接读写 `tier.db` 的控制表（`status` / `pause` / `resume` / `set` / `migrate` / `promote`） | 

## 核心能力

### 1. S3 API 兼容面（完整 SigV4）

* **认证与权限**：支持 `Authorization` 头签名、最长 7 天的 query-string 预签名 URL 与 `UNSIGNED-PAYLOAD` 直传；支持多组 `client_creds`，可按凭据配置 `read_only` 与 `allowed_prefixes`；支持按桶或前缀开放匿名只读（`public_read_buckets` / `public_read_prefixes`）；宽松放行 CORS（`OPTIONS` 免认证）。

* **寻址**：同时支持 path-style 与 virtual-host style（配置 `base_host`），保留 key 中的 `%2F`、空段与结尾斜杠。

* **桶操作**：`CreateBucket`（`409 BucketAlreadyExists`）、`ListObjects` v1/v2（`prefix`/`delimiter`/`max-keys`）、`HeadBucket`、`DeleteBucket`（非空 `409 BucketNotEmpty`）、`?location`、`?versioning`（返回 `Suspended`）、`?uploads`、批量删除 `POST ?delete`（请求体 ≤2MB）；未实现的子资源（`?tagging`/`?acl`/`?policy`/`?cors`/`?lifecycle`/`?versions`）返回标准 `NotImplemented`。

* **对象与分片操作**：

  * `PUT`：流式写入、`Content-MD5` 写入前校验（不匹配返回 `400 BadDigest` 且不破坏旧对象）、`x-amz-meta-*`、`x-amz-storage-class`、`Transfer-Encoding: chunked` 以及 **aws-chunked 流式校验和解码**（`STREAMING-UNSIGNED-PAYLOAD-TRAILER`，校验 CRC32/CRC32C/SHA1/SHA256 trailer）。

  * `GET` / `HEAD`：单区间 `Range`（越界 `416 InvalidRange`）与标准条件请求（`If-Match` / `If-None-Match` / `If-Modified-Since` / `If-Unmodified-Since`）。

  * `CopyObject`：同池与跨池复制均为**零字节移动的纯映射插入**，安全处理自拷贝与 rclone 自拷。

  * `Multipart`：完整支持创建、分片上传、分片区间复制（`x-amz-copy-source-range`）、ETag 校验合并、中止与列分片；中断分片暂存超过 24 小时自动清理。

* **事件 Webhook**：支持配置 `webhooks`，按桶/前缀过滤 `ObjectCreated:*` / `ObjectRemoved:*` 事件并可选 HMAC-SHA256 签名。

### 2. 一致性、崩溃安全与自愈

* **两级细粒度锁**：名字层（key）与内容层（id）按固定顺序加锁杜绝死锁；释放、迁移与清扫均在内容锁下二次校验，确保不会误删并发重注册的新对象。

* **先拷后切、读时自愈**：迁移与提升先写目标池、再切换索引、最后删源；若持有池 miss，读路径自动探测其他池完成自愈。

* **SQLite WAL 持久化与原子写**：元数据实时落盘；本地池写入一律走临时文件 + 原子 `rename`；启动时按名字层重建引用计数，孤儿字节与 24 小时未动的暂存残片由周期清扫回收；`SIGTERM` / `SIGINT` 最多等待在途请求 30 秒优雅停机。

## 快速开始

### 构建

```
go build ./cmd/s3-proxy ./cmd/s3-store ./cmd/s3-admin

```

### 最小配置示例（带 Cloudflare R2 冷池，完整样例见 `cmd/s3-proxy/example.json`）

```
{
  "listen": "0.0.0.0:9000",
  "region": "us-east-1",
  "state_dir": "/var/lib/s3-proxy",
  "client_creds": [
    { "ak": "your-access-key", "sk": "your-secret-key" }
  ],
  "pools": [
    { "name": "local-hot", "backend": "local", "path": "/var/lib/s3-proxy/hot" },
    {
      "name": "r2-cold",
      "backend": "s3",
      "endpoint": "https://ACCOUNT_ID.r2.cloudflarestorage.com",
      "region": "auto",
      "bucket": "s3proxy-archive",
      "ak": "r2-access-key",
      "sk": "r2-secret-key"
    }
  ],
  "tiering": {
    "hot": ["local-hot"],
    "cold": ["r2-cold"],
    "cold_after": "720h",
    "scan_interval": "1h",
    "max_hot_bytes": 0,
    "promote_on_access": true
  }
}

```

### 运行与验证

```
s3-proxy -config config.json

# 使用任意 S3 客户端测试
aws --endpoint-url http://localhost:9000 s3 mb s3://mybucket
aws --endpoint-url http://localhost:9000 s3 cp big-file.tar s3://mybucket/
s3-admin /var/lib/s3-proxy/tier.db status

```

## 配置参考

### 顶层字段

| 字段 | 说明 | 默认值 | 
| ----- | ----- | ----- | 
| `listen` | HTTP/HTTPS 监听地址 | `0.0.0.0:9000` | 
| `tls_cert` / `tls_key` | HTTPS 证书与私钥路径（需成对提供） | 空（纯 HTTP） | 
| `region` | SigV4 签名区域 | `us-east-1` | 
| `base_host` | 启用 virtual-host 寻址的根域名（如 `s3.example.com`） | 空（仅 path-style） | 
| `state_dir` | SQLite 索引 `tier.db` 与分片暂存目录 | `state` | 
| `client_creds` | 客户端凭据列表，每项含 `ak`、`sk`，可选 `read_only`、`allowed_prefixes` | 必填（至少一对） | 
| `max_object_bytes` | 单对象大小上限（字节，在 PUT / UploadPart / Complete 三处强制；`0` 不限） | `0` | 
| `public_read_buckets` | 允许匿名只读的桶名列表 | 空 | 
| `public_read_prefixes` | 允许匿名只读的 `bucket/prefix` 列表 | 空 | 
| `webhooks` | 事件通知列表，每项含 `url`、`events`、可选 `bucket`、`prefix`、`secret` | 空 | 

### `pools`（池名不可重复）与 `tiering`

| 字段 | 说明 | 默认值 | 
| ----- | ----- | ----- | 
| `pools[].name` / `backend` | 池名与后端类型（`local` 或 `s3`） | 必填 | 
| `pools[].path` | `local` 后端数据目录 | — | 
| `pools[].endpoint` / `region` / `bucket` / `ak` / `sk` | `s3` 后端配置；`bucket` 与 `region` 必填（Cloudflare R2 填 `auto`） | — | 
| `pools[].insecure` / `timeout` | `s3` 后端跳过 TLS 校验 / 单请求超时 | `false` / 默认 | 
| `tiering.hot` / `cold` | 写入热池（**必须恰好 1 个**）与迁移冷池列表（0 个或多个，轮询分发） | 必填 / 空 | 
| `tiering.cold_after` / `scan_interval` | 空闲冷判定时长 / 迁移与清扫循环周期 | `168h` / `1h` | 
| `tiering.max_hot_bytes` / `promote_on_access` | 热池字节配额（`0` 不限） / 冷读自动提升回热池 | `0` / `false` | 

## 外部控制平面（SQLite + `s3-admin`）

`s3-proxy` **不开放 HTTP 管理端口**，`state_dir/tier.db` 即完整状态与控制面：

* 可直接只读查询表与 `v_cold_status` 视图查看各资源空闲秒数。

* 运维控制通过 `s3-admin` 写入 `control(k,v)`（策略热覆盖）与 `commands(seq,verb,arg)`（一次性操作），写入后 `touch tier.db.ctl` 哨兵文件毫秒级生效（兜底 60 秒轮询）。

* **警告**：请勿直接修改 `objects` / `resources` / `buckets` 表，进程内存 map 为权威状态，手工改动会被业务写入覆盖。详细控制协议见 [`CONTROL.md`](CONTROL.md)。

## 已知限制

* **定期备份 `tier.db`**：索引丢失后 `Rebuild()` 仅能从池列表恢复内容层（标记 `refs=-1` 防误删），无法还原桶名与 key 映射。

* **无对象版本控制**：覆盖同名 key 会释放旧内容引用，最后一次引用归零即从所有池删除。

* **内部 `tmp` 桶保留给暂存**：24 小时清扫按 32/64 位小写 hex（含 `.tmp`/`.meta.json` 后缀）形状清理暂存残片，请勿在名为 `tmp` 的桶中存放此类命名对象；独立运行的 `s3-store` 不执行自动清扫。

## 开发与测试

```
go test -race -count=1 ./...
go vet ./...

```

全量代码审查记录见 [`REVIEW.md`](REVIEW.md)。CI（`.github/workflows/ci.yml`）在每次 push/PR 执行 `gofmt`、`go vet` 与 `-race` 测试；打 `v*` 标签自动发布 Linux（amd64/arm64）、Windows（amd64）与 macOS（arm64）二进制。

## Atlas Workshop 生态

本仓库可独立部署，也作为 [**atlas-workshop**](https://github.com/Hana-ame/atlas-workshop) 容器内默认开启的本地对象存储引擎（`127.0.0.1:9000`），为 [**atlas-hybrid-canvas**](https://github.com/Hana-ame/atlas-hybrid-canvas) 等组件提供热/冷分层存储支持。