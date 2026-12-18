# s3proxy (`v1.0.7`)

零 CGO 的 Go S3 兼容冷热分层存储网关（主命令 `s3-proxy`，独立本地池 `s3-store`，本地控制 CLI `s3-admin`）：

- 所有写入先落**热池**（通常为本地磁盘），按访问热度与配额后台迁移至一个或多个**冷池**（R2 / S3 / MinIO / 其他本地池）。
- 内置 SHA-256 内容寻址去重、SQLite WAL 索引、singleflight 冷读提升、可选只读/前缀凭据、公开读桶与对象事件 Webhook。
- **无 HTTP 管理端口**：控制面仅通过本地 `s3-admin` CLI 操作 `state_dir/tier.db`。

## 接口与鉴权

| 入口 / 方法 | 路径 / 命令 | 鉴权 | 说明 |
| --- | --- | --- | --- |
| `GET` | `/healthz` | 匿名 | 健康检查（不与桶路由冲突） |
| `OPTIONS` | `/*` | 匿名 | CORS 预检 |
| `GET` / `HEAD` | `/<bucket>/<key>` | 公开读桶/前缀匿名；否则 SigV4 | 下载、`Range`、条件请求、可选冷读提升 |
| `PUT` / `POST` / `DELETE` | `/<bucket>`、`/<bucket>/<key>`、分片/复制/批量删 | SigV4 / 预签名（或 `S3_NO_AUTH=true`） | 桶管理、流式上传、去重复制、Multipart（≤2MB 批量删除 XML） |
| `s3-admin` | `status` / `pause` / `resume` / `set` / `migrate` / `promote` | 本地读写 `tier.db` | 运行时策略热更新与强制迁入/提升 |

## 快速开始与测试

```sh
go build ./cmd/s3-proxy ./cmd/s3-store ./cmd/s3-admin
s3-proxy -config config.json   # 参考 cmd/s3-proxy/example.json，默认监听 :9000

go test -race -count=1 ./...
go vet ./...
```

## 关键限制与生态协同

- 需定期备份 `tier.db`：索引丢失后仅能恢复内容层，无法还原桶名与 key 映射。
- 无对象版本控制；桶名 `tmp` 保留给暂存清扫。
- 在 [**atlas-workshop**](https://github.com/Hana-ame/atlas-workshop) 中由 [**atlas-hybrid-canvas**](https://github.com/Hana-ame/atlas-hybrid-canvas)（`:8787`）内置反代直接按 `/<ATLAS_S3_BUCKET>/*` 零前缀转发（保留原始 `Host` 头以兼容 SigV4），无需 Nginx。详见 [`CONTROL.md`](CONTROL.md)、[`REVIEW.md`](REVIEW.md) 与 [`changelog/`](changelog/)。
