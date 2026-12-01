# 2026-12-02 — Webhook 默认拒绝回环与私网地址（SSRF 加固）

> 本仓库此前无 `changelog/` 目录，变更记录从本篇开始按「日期 + 主题」归档；对应提交 `c948981`。

## 变更（Changed / Added）

- **`WebhookConfig` 新增 `allow_private_ips`**（[`internal/api/webhook.go`](../internal/api/webhook.go)，JSON 字段 `allow_private_ips`，默认 `false`）：
  为 webhook 出站连接增加第二道内网拦截维度，与既有的 `allow_metadata_ips` 并列。
- **默认 dispatcher 客户端改为严格模式**：
  `newWebhookHTTPClient(rejectMetadataIPs, rejectPrivateIPs)` 由单参数扩为双参数；
  `webhookDispatcher.client = newWebhookHTTPClient(true, true)`，即**默认同时拒绝** metadata / link-local 与私网 / 回环。
- **新增 `isPrivateOrLoopbackIP(ip)`**：
  `ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified()`
  - 回环：`127.0.0.0/8`、`::1`
  - 私网：`10/8`、`172.16/12`、`192.168/16`、IPv6 ULA `fc00::/7`
  - 未指定：`0.0.0.0`、`::`
- **拦截发生在 `DialContext` 的解析后、连接前**：先 `net.DefaultResolver.LookupIPAddr(ctx, host)` 拿到全部 A/AAAA，逐个判定，命中即返回错误（`webhook target resolves to blocked private/loopback IP`）。这样域名解析到内网（DNS rebinding 的常见形态）同样被拦，不只挡字面量 IP。

## 测试（Tests）

- [`internal/api/upgrade_test.go`](../internal/api/upgrade_test.go) 新增 `TestUpgradeWebhookBlocksPrivateIPsByDefault`：
  webhook 指向 `httptest` 的 `127.0.0.1` 服务、不设 `AllowPrivateIPs`，`PUT` 对象后 300ms 内该服务**未被命中**，断言默认即拦截。
- 既有 `TestUpgradeWebhookDeliversObjectCreated` 显式补 `AllowPrivateIPs: true` —— 它本来就靠 `httptest` 回环地址收包，默认收紧后必须显式放开。
- [`.github/workflows/ci.yml`](../.github/workflows/ci.yml)：把 `TestUpgradeWebhookBlocksPrivateIPsByDefault` 加入 `-run` 的必过用例清单（缺失即 CI 失败），防止后续被静默删掉。

## 验证（Verification）

* 仓库 CI（GitHub Actions，提交 `c948981`）通过；`TestUpgradeWebhookBlocksPrivateIPsByDefault` 与 `TestUpgradeWebhookDeliversObjectCreated` 同批执行。
* 本机未装 Go 工具链，两个用例的本地复跑未执行，以上结论以 CI 结果为准。

## 追加：两个开关彻底解耦（同批次）

上面那条"`allow_metadata_ips` 会连带放开私网"的失真已经修掉，不再是已知限制。

### 变更

- **拆成 4 个专用客户端**（[`internal/api/webhook.go`](../internal/api/webhook.go)）：

  | 字段 | `rejectMetadataIPs` | `rejectPrivateIPs` | 触发条件 |
  | --- | --- | --- | --- |
  | `client` | `true` | `true` | 默认：两维都拒 |
  | `allowPrivateClient` | `true` | `false` | 仅 `allow_private_ips` |
  | `allowMetaOnlyClient` | `false` | `true` | 仅 `allow_metadata_ips` |
  | `allowAllClient` | `false` | `false` | 两者都为 true |

- **`deliver()` 的客户端选择改为四路 `switch`**：

  ```go
  switch {
  case task.hook.AllowMetadataIPs && task.hook.AllowPrivateIPs:
      cli = d.allowAllClient
  case task.hook.AllowPrivateIPs:
      cli = d.allowPrivateClient
  case task.hook.AllowMetadataIPs:
      cli = d.allowMetaOnlyClient
  }
  ```

  于是"只放开私网、仍然拒绝云 metadata 地址"这种最常用的调试姿态第一次真正可用。
- **`close()` 逐个关闭 4 个客户端的空闲连接**（补丁原版漏了这里，会编译失败）：`allowMetaClient` 已不存在，改成遍历切片统一 `CloseIdleConnections()`。

### 新增用例

- `TestWebhookAllowPrivateStillBlocksMetadataIP`（[`internal/api/webhook_ssrf_test.go`](../internal/api/webhook_ssrf_test.go)）：
  `AllowPrivateIPs: true` + `AllowMetadataIPs: false`，指向 `169.254.169.254` 的 webhook 必须仍被拦截，指向回环的必须放行 —— 锁住"两维独立"这个语义，防止以后又被合并回一个客户端。

## 验证（Verification）

* 本地 `GOTOOLCHAIN=go1.26.8 go test -race -count=1 ./...` **全绿**（`internal/api` 5.4s、`internal/tier` 5.6s）。
* `gofmt -l .` 无输出（CI 的 `gofmt` 门禁通过）。
* 仓库 CI（GitHub Actions）通过。

## 注意事项与边界（Caveats）

- **`net.IP.IsPrivate()` 不含 CGNAT**（`100.64.0.0/10`）、不含 IPv4 链路本地（`169.254/16`，后者由 `isMetadataIP` 单独负责）、不含 `198.18/15` 基准测试网段。这些场景下仍可出站。
- **不防 DNS 重绑定后二次解析**：`LookupIPAddr` 只在拨号前解析一次，若攻击者控制的 DNS 在判定与 `DialContext` 之间变更应答，实际连接可能落到未校验的地址。当前实现已覆盖「一次性解析到内网」的绝大多数场景，但没有 pin 住解析结果。
- **`allow_private_ips: true` 属高危配置**：仅在本机调试或内网自建接收端时使用，生产环境应保持默认 `false`。现在它**不再**顺带放开 metadata 地址。
- **4 个客户端常驻**：每个 `http.Client` 携带自己的连接池与 `DialContext` 闭包，空转成本可忽略，但 `close()` 必须全部回收 —— 漏一个就会在进程退出时留住 keep-alive 连接。
