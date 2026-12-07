# `internal/gate` — S3Proxy 权限门禁包

本包承载 `s3proxy` 的多租户凭证策略（`CredPolicy`）、公开只读规则（`PublicReadBuckets` / `PublicReadPrefixes`）与无鉴权直通开关。`internal/api` 中的对象/桶业务处理器通过 `gate.Authorizer` 接口完成授权判定，不再散落 `s.noAuth` 分支。

## 一键关闭开关

| 配置方式 | 生效值 | 行为 |
| --- | --- | --- |
| 环境变量 `S3_NO_AUTH` / 配置文件 `"no_auth"` | `true` / `1` | `Server.SetNoAuth(true)` 切换为 `gate.NewNoopAuthorizer()`，跳过 SigV4 校验、`CredPolicy` 前缀/只读限制及匿名响应头覆写限制（仅用于 CI / 本地自测）。 |

## 核心类型与接口（`gate.go`）

- `CredPolicy`：单凭证的 `read_only` 与 `allowed_prefixes`（按路径段边界匹配，防止 `dir` 误匹配 `dir-secret`）。
- `AccessConfig`：全局 `CredPolicies`、`PublicReadBuckets`、`PublicReadPrefixes` 配置。
- `Authorizer` 接口：
  - `Enabled() bool`
  - `AllowPublicRead(method, bucket, key string) bool`
  - `AllowResponseOverrides(ak string) bool`
  - `CheckBulkDelete(ak, bucket string) *DenyError`
  - `CheckAccess(ak, method, bucket, key string) *DenyError`
  - `HasPrefixRestriction / IsBucketAllowed / IsObjectKeyAllowed / IsCommonPrefixAllowed`
- 两种实现：
  - `NewPolicyAuthorizer(access *AccessConfig)`：生产默认策略门禁。
  - `NewNoopAuthorizer()`：`S3_NO_AUTH=true` 时的零开销直通门禁。

## 边界约束

- 本体数据与执行底线（`maxObjectBytes` 流式上限、`DeleteObjects` 1000 键与 2MB XML 上限、Presigned POST `key` 路径穿越拦截、Webhook 出站 SSRF 防护、管理 UDS 0700/0600 权限）保留在本体模块，不受 `S3_NO_AUTH` 关闭。
