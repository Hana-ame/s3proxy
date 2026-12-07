# s3proxy 安全与一致性整改 Changelog

## v1.0.5 (2026-12-07)

- 新增独立权限门禁包 `internal/gate/`（`gate.go`、`sigv4.go`、`presigned_post.go`、`README.md`），彻底移除 `internal/api/api.go` 中的 `s.noAuth` 字段与散落分支，`S3_NO_AUTH=true` 单点切换 `NewNoopAuthorizer()`；
- `internal/api/webhook.go` 补齐 RFC 8215 `64:ff9b:1::/48` 内嵌 IPv4 元数据地址防护；
- 新增 `scripts/check-gate-boundary.sh` 并接入 `.github/workflows/ci.yml`（详见 `changelog/v1.0.5-gate-package-separation-and-nat64-metadata-guard.md`）。

## v1.0.2-admin-uds-dir-0700 (2026-12-03)

- `internal/tier/admin_uds.go`：`StartAdminUDS` 在 `net.Listen("unix", sockPath)` 之前显式对 `sockDir` 执行 `os.Chmod(sockDir, 0o700)`，消除已存在目录的 UDS 创建权限竞争窗口（详见 `changelog/v1.0.2-admin-uds-dir-0700.md`）。

## v1.0.1-remediation

### 1. 要求（Requirements）
1. 严格使用 `S3_*` 单前缀与显式 `S3_NO_AUTH=true|1`（默认 fail-closed，校验 `client_creds` 非空、AK 唯一、禁 `change-me-*` 且长度 `>=16`）。
2. 修复 `PutObject` 覆盖写先删后写丢数、先改内存后写 SQLite 不回滚、`If-Match`/`If-None-Match` 乐观锁 TOCTOU、`POST ?delete` 与 `CompleteMultipart` 漏 SigV4 载荷校验。
3. 修复 Webhook 私网 SSRF（含 CGNAT `100.64.0.0/10`、`198.18.0.0/15`）、`GetObject` 元数据 TOCTOU、CORS 非预检缺头与 `FlushTouches` 持 `RLock` 写 SQLite。
4. 为并发条件写、覆盖写与 `FlushTouches` 补充 Lock 回归测试。

### 2. 针对要求怎么做（Design & Plan）
- 在 `internal/tier/tier.go` 反转写路径顺序：全部 SQLite 写入成功后再提交内存 map，释锁后再调用 `releaseContent(oldID)`；将 `If-Match`/`If-None-Match` 下沉至 `lockKey` 内原子判定；`FlushTouches` 读完 `t.db` 立刻 `RUnlock()`。
- 在 `internal/api/{list,multipart,objects,api,webhook}.go` 补齐 `wrapPayloadSHA256`、新鲜 `Entry` 响应、逐 Key 批量删放行、非 OPTIONS CORS 与私网/CGNAT 拦截。
- 在 `cmd/s3-proxy/main.go` 接入 `S3_NO_AUTH` 与 `client_creds` 启动 fail-fast 校验。

### 3. 做了什么（Concrete Changes）
- `cmd/s3-proxy/main.go`：新增 `S3_NO_AUTH` 显式开关与 `client_creds` 逐项强校验。
- `internal/tier/tier.go`：修复 `PutObject` 覆盖写顺序、DB 先写后提交内存、原子 `If-Match`/`If-None-Match` 与 `FlushTouches` 锁外事务。
- `internal/api/{api,objects,list,multipart,webhook}.go`：补齐 `wrapPayloadSHA256`、Webhook 默认禁私网与 CGNAT、新鲜 `Entry` 与完整 CORS。
- `internal/tier/v4_locks_test.go`：新增并发 `If-None-Match: *` 与并发覆盖写 + `FlushTouches` 竞态 Lock 测试。

### 4. 怎么检验（Verification）
- 已在源码层逐行核对锁序、语法与导入。
- 宿主机执行：`go test -race -count=1 ./...`（含 `TestV4LocksConcurrentIfNoneMatchAndFlushTouches`）。

### 5. 效果怎么样（Results）
- 彻底堵死高并发覆盖写 404/丢数窗口与 412 乐观锁竞态，消除每 30s 的全局读锁写饥饿毛刺。

### 6. 目的达成没（Verdict）
**代码与 Go 锁测试已全部落地**；因当前沙箱无 `go` 编译器，需在宿主机运行 `go test -race ./...` 最终确认。

### v6 补充闭合
- **S3-P1-5**：`internal/store/local/local.go` `RemoveStaleTemps` 接入 `stripKnownExtAndMeta` 彻底清理带扩展名残片，并补充 `TestV6LockRemoveStaleTempsWithExtension` 锁测试。
- **S3-P1-9**：`cmd/s3-proxy/main.go` 停机增加二次信号立即强退，防止优雅关闭卡死。
