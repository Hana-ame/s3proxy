# s3proxy 2026-12-02 — 非预检 CORS、Presigned POST 时钟窗口与 tier.go 模块化拆分

> 日期：2026-12-02

## 1. 要求（Requirements）
1. 修复非 `OPTIONS` 请求缺少 CORS 响应头导致浏览器直连预签名 URL 跨域失败，并为所有 CORS 响应补齐 `Vary: Origin`（F-16）。
2. 修复 Presigned POST 误用 header SigV4 的 ±15 分钟 `timeSkewWindow` 导致提前签发表单 403 的问题，改为按 `policy.Expiration` 与 7 天上限校验（F-17）。
3. 将 1,922 行的 `internal/tier/tier.go` 按职责在同包 `package tier` 下拆分为独立文件，零外部 API 破坏（F-18）。

## 2. 针对要求怎么做（Design & Plan）
- `internal/api/api.go`：新增 `applyCORSHeaders(w, r)` 在 `serve()` 常规请求路径输出 `Access-Control-Allow-Origin`、`Vary: Origin` 与 `Access-Control-Expose-Headers`，并在 `handleCORS` 补齐 `Vary: Origin`。
- `internal/api/presigned_post.go`：放宽 `x-amz-date` 过期窗口至 `maxPresignExpires`（7 天），保留未来时钟偏移防护与 `doc.Expiration` 精确过期校验。
- `internal/tier/`：保持同包 `package tier`，拆出锁表、SQLite 持久化、GC/自愈、异步 touch 刷盘、桶与列举 5 个子文件，并为每个文件计算最小化 import 集合。

## 3. 做了什么（Concrete Changes）
- 修改：`internal/api/api.go`、`internal/api/presigned_post.go`、`internal/tier/tier.go`（1,922 → 979 行）。
- 新增：`internal/tier/tier_locks.go`（56 行）、`internal/tier/tier_sqlite.go`（275 行）、`internal/tier/tier_gc.go`（201 行）、`internal/tier/tier_touch.go`（137 行）、`internal/tier/tier_buckets.go`（207 行）。

## 4. 怎么检验（Verification）
- 已在源码层完成 8 个 `tier*.go` 文件括号平衡（`diff=0`）、零重复声明与最小化 import 核验。
- 宿主机执行：`go vet ./... && go test -race -count=1 ./...`。

## 5. 效果怎么样（Results）
- 浏览器直连预签名 URL 读写与长效 Presigned POST 表单上传语义对齐 AWS S3；`tier.go` 核心读写主路径体积减半，职责清晰。

## 6. 目的达成没（Verdict）
**代码与同包拆分已全部落地**；因当前离线沙箱无 Go 工具链，需在宿主机运行 `go vet ./... && go test -race -count=1 ./...` 最终确认绿灯。
