# s3proxy — 分层去重 S3 兼容存储网关

**s3proxy**（主命令 `s3-proxy`）是一个使用 Go 编写、零 CGO 的 S3 兼容存储网关：前端提供完整 SigV4 S3 HTTP API，后端支持可插拔的本地与远程 S3 存储池，中间内置**热/冷自动分层**、**SHA-256 内容寻址去重**、**SQLite WAL 崩溃安全索引**以及可选的只读凭据、公开读桶与事件 Webhook。

* 所有写入先落**热池**（通常为本地磁盘），享受低延迟读写。
* 后台循环按最久未访问顺序，将空闲超过 `cold_after` 或超出 `max_hot_bytes` 配额的对象迁往一个或多个**冷池**（如 Cloudflare R2、MinIO、AWS S3 或其他本地池）。
* 开启 `promote_on_access` 时，冷对象读取会自动提升回热池（并发读取经 singleflight 合并为单次传输）。

## 完整接口与访问权限总览

`s3-proxy` **不开放任何 HTTP 管理端口**；全部控制面通过 `state_dir/tier.db`（SQLite）和本地 `s3-admin` CLI 完成。下表按 **匿名 Client**、**带 Auth（SigV4 凭据）**、**Admin（本地 `s3-admin` / `tier.db`）** 标出全部接口：

| 入口 / 方法 | 路径 / 命令 | 访问权限 | 鉴权凭据 / 条件 | 说明 |
| --- | --- | --- | --- | --- |
| `OPTIONS` | `/*` | **匿名 Client** | 无 | CORS 预检放行（免认证） |
| `GET` / `HEAD` | `/<bucket>/<key>` | **匿名 Client / 带 Auth** | 命中 `public_read_buckets` 或 `public_read_prefixes` 时匿名；否则需 SigV4 | 对象下载、单区间 `Range`、条件请求；冷读可触发自动提升 |
| `PUT` / `DELETE` / `POST` | `/<bucket>`、`/?location`、`/?versioning`、`/?uploads`、`/?delete` | **带 Auth** | SigV4 `Authorization` 或预签名 URL（受 `read_only` / `allowed_prefixes` 约束） | 桶创建/列表/删除、位置/版本探测与批量删除（≤2MB） |
| `PUT` / `POST` / `DELETE` | `/<bucket>/<key>`、`?x-amz-copy-source`、`?uploads`、`?partNumber&uploadId`、`?uploadId` | **带 Auth** | SigV4（含 `UNSIGNED-PAYLOAD` 与 `aws-chunked` 流式校验和） | 流式上传、去重复制、分片上传与合并 |
| `s3-admin` CLI | `status` / `pause` / `resume` / `set` / `migrate` / `promote` | **Admin（本地）** | 宿主机/容器内直接读写 `state_dir/tier.db` | 运行时策略热覆盖与一次性强制迁移/提升，毫秒级生效 |

> 在 `atlas-workshop` 套件中，`s3-proxy` 默认监听容器内 `127.0.0.1:9000`，并通过 nginx 的 `Host: s3.*` / `s3proxy.*` vhost 在 `:8080` **零前缀对外暴露**：对象路径与独立部署完全一致，即原生 `/<bucket>/<key>`，没有 `/s3` 前缀。任何 S3 客户端都可直接用 SigV4 访问 `http(s)://s3.<host>:8080/<bucket>/<key>`；`atlas-hybrid-canvas` 的 `/api/storage/*` 只是额外提供的便利 API，并非唯一入口。

## 架构与两层数据模型

```text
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
* **组件**：`s3-proxy`（`cmd/s3-proxy` 主服务）、`s3-store`（`cmd/s3-store` 独立本地池服务端）、`s3-admin`（`cmd/s3-admin` 控制 CLI）。

## 快速开始

```sh
# 构建
go build ./cmd/s3-proxy ./cmd/s3-store ./cmd/s3-admin

# 运行（完整配置样例见 cmd/s3-proxy/example.json）
s3-proxy -config config.json

# 使用任意 S3 客户端测试
aws --endpoint-url http://localhost:9000 s3 mb s3://mybucket
aws --endpoint-url http://localhost:9000 s3 cp big-file.tar s3://mybucket/
s3-admin /var/lib/s3-proxy/tier.db status
```

## 配置参考

| 字段 | 说明 | 默认值 |
| --- | --- | --- |
| `listen` / `tls_cert` / `tls_key` | 监听地址与可选 HTTPS 证书对 | `0.0.0.0:9000` / 空 |
| `region` / `base_host` / `state_dir` | 签名区域、virtual-host 根域名、SQLite 索引目录 | `us-east-1` / 空 / `state` |
| `client_creds` | 客户端凭据列表（`ak`、`sk`、可选 `read_only`、`allowed_prefixes`） | 必填 |
| `max_object_bytes` | 单对象大小上限（字节，`0` 不限） | `0` |
| `public_read_buckets` / `public_read_prefixes` | 允许匿名只读的桶或 `bucket/prefix` 列表 | 空 |
| `webhooks` | 事件通知列表（`url`、`events`、可选 `bucket`、`prefix`、`secret`） | 空 |
| `pools[]` | 存储池（`local` 配 `path`；`s3` 配 `endpoint`、`region`、`bucket`、`ak`、`sk`） | 必填 |
| `tiering` | `hot`（恰好 1 个）、`cold`、`cold_after`、`scan_interval`、`max_hot_bytes`、`promote_on_access` | `168h` / `1h` / `0` / `false` |

## 已知限制与开发测试

* **定期备份 `tier.db`**：索引丢失后 `Rebuild()` 仅能恢复内容层（标记 `refs=-1` 防误删），无法还原桶名与 key 映射。
* **无对象版本控制**；桶名 `tmp` 保留给 24 小时暂存清扫；独立运行的 `s3-store` 不执行自动清扫。
* 运行测试：`go test -race -count=1 ./...`、`go vet ./...`（详细协议见 [`CONTROL.md`](CONTROL.md) 与 [`REVIEW.md`](REVIEW.md)）。

## Atlas Workshop 生态

本仓库可独立部署，也作为 [**atlas-workshop**](https://github.com/Hana-ame/atlas-workshop) 容器内默认开启的对象存储引擎：容器内监听 `127.0.0.1:9000`，并通过 `Host: s3.*` vhost 在 `:8080` 以原生 `/<bucket>/<key>` **零前缀对外暴露**。无论独立部署还是打包进 `:8080`，对象路径始终是 `/<bucket>/<key>`，不添加任何前缀；为 [**atlas-hybrid-canvas**](https://github.com/Hana-ame/atlas-hybrid-canvas) 等组件提供热/冷分层存储支持。
