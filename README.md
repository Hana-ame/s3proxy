# s3-proxy

一个 Go 编写的 S3 兼容存储网关,前面是完整的 S3 HTTP API,后面是可插拔的存储后端,中间夹一层**热/冷分层策略**和**内容寻址去重**。

- 所有写入先落"热池"(通常是本地磁盘)
- 后台循环把空闲超过 `cold_after`(或超出热池字节配额)的对象迁到任意多个"冷池"(远程 S3 兼容服务,如 Cloudflare R2、MinIO,或额外的本地池)
- 冷对象的读取可以自动提升回热池(`promote_on_access`)

## 功能报告

### 1. S3 API 兼容面(完整 SigV4)

**认证**
- SigV4 签名:支持 `Authorization` 头签名与 query-string 预签名 URL(浏览器直链,最长 7 天,按 AWS 上限);`UNSIGNED-PAYLOAD` 直传
- 多组客户端凭据 `client_creds`(ak→sk 列表),按签名匹配
- CORS:预检/响应宽松放行(浏览器预签名 URL 场景),OPTIONS 免认证

**桶操作**
| 操作 | 说明 |
|---|---|
| PUT `/bucket` | CreateBucket(已存在返回 409 BucketAlreadyExists;忽略 body 里的 LocationConstraint,桶一律建在配置的池上) |
| GET `/bucket` | ListObjects:v1(`marker`)与 v2(`list-type=2`、`continuation-token`、`start-after`)双版本,`prefix`/`delimiter`/`max-keys` 分页(含 `max-keys=0`) |
| HEAD `/bucket` | HeadBucket |
| DELETE `/bucket` | DeleteBucket(非空返回 409 BucketNotEmpty) |
| GET `/?location` | 返回配置的 region |
| GET `/?versioning` | 报告 `Suspended`(未实现版本控制,客户端探测即可继续) |
| GET `/?uploads` | ListMultipartUploads |
| POST `/?delete` | 批量删除(请求体 ≤2MB,返回每个 key 的删除/错误) |
| `?tagging`/`?acl`/`?policy`/`?cors`/`?lifecycle`/`?versions` | 未实现,返回标准 `NotImplemented`(不会静默落到列表) |

**对象操作**
- **PUT**:流式写入,支持 `Content-MD5` 写入前校验(不匹配 → 400 BadDigest,不留任何痕迹、不碰旧对象);`x-amz-meta-*` 元数据、`x-amz-storage-class`、`Content-Type`;未知长度(`Transfer-Encoding: chunked`)上传;**aws-chunked 流式校验和解码**(`STREAMING-UNSIGNED-PAYLOAD-TRAILER`,新版 AWS SDK 默认):自动解帧存原始字节,CRC32/CRC32C/SHA1/SHA256 trailer 不匹配返回 BadDigest
- **GET/HEAD**:单区间 Range(`bytes=a-b`/`a-`/`-n` 后缀)、越界 416 InvalidRange(带 `Content-Range: bytes */size`);条件请求 `If-Match`/`If-None-Match`/`If-Modified-Since`/`If-Unmodified-Since`(304/412 语义与 AWS 一致,支持 `*` 与 etag 列表)
- **CopyObject**(`PUT ?x-amz-copy-source`):同池/跨池复制,**零字节移动的纯映射插入**;自拷贝(refcount net zero)与 rclone 自拷场景安全;源缺失区分 NoSuchBucket/NoSuchKey
- **DELETE**:删除 key,释放旧内容引用
- **Multipart**:`POST ?uploads` 创建、`PUT ?partNumber&uploadId` 上传分片、`PUT ?partNumber&uploadId`+copy-source 分片复制(带 `x-amz-copy-source-range` 区间)、`POST ?uploadId` 完成(校验客户端提供的各分片 ETag)、`DELETE ?uploadId` 中止(重复中止返回 404 NoSuchUpload)、`GET ?uploadId` 列分片(`part-number-marker`/`max-parts`);分片暂存超过 24h 自动清理,磁盘不会被中断的会话耗尽

**寻址**
- path-style 与 virtual-host style(`base_host`,带端口也不回退 path-style)
- key 保留 `%2F`、空段、结尾斜杠(与 S3 key 语义一致)

### 2. 热/冷分层与内容去重

- **内容寻址**:对象按 sha256 内容寻址,同一内容上传到不同 key 在全部池中只存一份
- **引用计数**:多个 key 引用同一 id;覆盖/删除按 refcount 释放,最后一次引用消失时从**所有池**清除字节(无对象版本)
- **去重**:同内容重传 → 丢弃刚写入的字节、refcount++(同 key 重传/自拷贝 net zero,不膨胀)
- **迁移**:后台循环按资源评估——idle 超过 `cold_after` 或超出热池配额(`max_hot_bytes`)的对象,按最久未访问排序迁往冷池(多冷池 round-robin)
- **冷读提升**:`promote_on_access` 开启时冷对象读取自动迁回热池;同一 id 的并发提升由 singleflight 合并为一次传输
- **读时自愈**:持有池 miss 时自动探测其他池(迁移中途崩溃的恢复路径)
- **存储类透传**:`x-amz-storage-class` 随对象存取,S3 冷池按原类回写

### 3. 一致性保证

- 名字层(key)与内容层(id)两级细粒度锁,所有操作按固定顺序取锁(防 ABBA 死锁)
- 引用计数只在 `t.mu` 下变更;释放/迁移/sweep 在内容锁下执行并锁下 re-check——sweep 与并发重注册互斥,不可能误删刚注册的新字节
- 传输先拷贝到目标池、再翻转索引、最后删源,读者任何时刻读到完整字节
- 启动按名字层重建引用计数,修复崩溃窗口残留的幻影引用;`refs=0` 孤儿由周期扫描回收

### 4. 崩溃安全与自愈

- **SQLite(WAL)索引**实时落盘:重启不会瞬时清空热池,迁移状态、refcount 全部可恢复
- **原子写**:本地池字节与元数据都是 temp 文件 + rename,读者永远看不到半写对象;中断 PUT 不损坏旧对象
- **暂存残片清扫**:所有池(热+冷,本地与 S3)每周期清理 24h 未动的暂存残片——`tmp/` 下 32/64 位 hex 命名(含 `.tmp`/`.meta.json` 后缀)与本地池根目录 `<id>.tmp`;形状门控,用户对象(即使名字以 `.tmp` 结尾)不误删
- **优雅停机**:SIGTERM/SIGINT 等待在途请求最多 30s,再按 Ctrl-C 强制退出
- **迁移中断**:字节已在目标池的残片由索引自愈(读时探测)或 Rebuild 回收,不会丢数据

### 5. 存储后端(可插拔)

| 后端 | 说明 |
|---|---|
| `local` | 本地文件系统:原子写、sidecar 元数据、Range 服务、chunked 未知长度;也提供独立二进制 `s3-store` 把该池暴露为 S3 端点(池在另一台机器时) |
| `s3` | 任意 S3 兼容服务(Cloudflare R2、MinIO、AWS……):prefix 模式单远程桶存全部内容 id;`insecure` 跳过 TLS、`timeout` 每请求超时;`region` 必填(R2 填 `auto`);CreateBucket 的 LocationConstraint 按服务端能力发送 |

### 6. 控制面与运维

- **无 HTTP 管理端口**:`state_dir/tier.db`(SQLite)即全部状态与控制面——`control(k,v)` 运行时策略覆盖、`commands(seq,verb,arg)` 一次性操作,写后 touch 哨兵文件毫秒级生效(兜底 60s 轮询)
- **s3-admin CLI**:`status` / `pause` / `resume` / `set --cold-after= --max-hot-bytes=` / `migrate` / `promote`
- **配置校验**:启动时拒绝非法组合——s3 池缺 `region`(R2 提示填 `auto`)、缺 `bucket`、per-bucket 模式(与去重冲突)、未知后端;错误在启动时报出而不是首个请求 403
- **重建**:`Rebuild()` 从池列表恢复内容层,名字层不可恢复(refs=-1 标记不会被误删)——建议定期备份 `tier.db`
- **CI**:gofmt / vet / `-race` 全量测试;`v*` 标签自动发布 linux(amd64/arm64)、windows(amd64)、darwin(arm64) 二进制

## 架构

```
                     S3 客户端 (aws cli / rclone / 任意 SDK)
                                    │  SigV4
                                    ▼
                     ┌─────────────────────────────┐
                     │  internal/api  S3 前端       │
                     │  (对象/桶/列表/复制/分片上传)  │
                     └──────────────┬──────────────┘
                                    ▼
                     ┌─────────────────────────────┐
                     │  internal/tier 分层引擎      │
                     │  名字层 key→id + 内容层 id→池 │
                     │  SQLite 索引 + 去重 + 迁移    │
                     └──────┬──────────────┬───────┘
                            ▼              ▼
                  ┌──────────────┐  ┌──────────────┐
                  │ 热池 (local)  │  │ 冷池 (s3×N)   │
                  │  所有写入落点  │  │  迁移目标      │
                  └──────────────┘  └──────────────┘
```

**两层模型**(镜像 S3 对象模型,见 `internal/tier` 包注释):

- **objects(名字层)**:`bucket/key` → 内容 id(sha256)+ 每 key 元数据。多个 key 可以引用同一 id
- **resources(内容层)**:`id` → 物理持有字节的池、引用计数、大小、etag。每个 id 在全部池里至多存在一份

池只按内容 id 存字节,**只有名字层知道名字**。这带来两个设计后果:

- S3 冷池必须用 prefix 模式(单一远程 bucket 存所有 id),per-bucket 模式与全局去重冲突(启动校验会拒绝)
- 索引丢失重建后内容层可从池列表恢复,但名字层(桶/key 名)不可恢复——`Rebuild()` 会打日志声明名字层丢失

## 组件

| 命令 | 作用 |
|---|---|
| `s3-proxy` | 主进程:对外 S3 API + 分层引擎(`cmd/s3-proxy`) |
| `s3-store` | 独立的本地存储池:把本地文件系统池暴露为 S3 兼容端点,用于池在另一台机器时(`cmd/s3-store`) |
| `s3-admin` | 控制 CLI:直接读写 `tier.db` 的 control/commands 表(状态、暂停/恢复、改策略、强制迁移/提升)(`cmd/s3-admin`) |

## 快速开始

构建:

```sh
go build ./cmd/s3-proxy ./cmd/s3-store ./cmd/s3-admin
```

配置(`cmd/s3-proxy/example.json` 是带 Cloudflare R2 冷池的完整示例):

```json
{
  "listen": "0.0.0.0:9000",
  "region": "us-east-1",
  "state_dir": "/var/lib/s3-proxy",
  "client_creds": [
    { "ak": "your-access-key", "sk": "your-secret-key" }
  ],
  "pools": [
    {
      "name": "local-hot",
      "backend": "local",
      "path": "/var/lib/s3-proxy/hot"
    },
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

运行:

```sh
s3-proxy -config config.json
```

客户端测一下(任意 S3 客户端):

```sh
aws --endpoint-url http://localhost:9000 s3 mb s3://mybucket
aws --endpoint-url http://localhost:9000 s3 cp big-file.tar s3://mybucket/
s3-admin state/tier.db status
```

## 配置参考

| 字段 | 说明 | 默认 |
|---|---|---|
| `listen` | HTTP 监听地址 | `0.0.0.0:9000` |
| `tls_cert` / `tls_key` | 启用 HTTPS(必须成对给) | 空 = 纯 HTTP |
| `region` | 签名区域 | `us-east-1` |
| `base_host` | 开启 virtual-host 寻址(如 `s3.example.com`,bucket 走 `mybucket.s3.example.com`) | 空 = 仅 path-style |
| `state_dir` | 索引 `tier.db` + 分片上传暂存(暂存超过 24h 自动清理) | `state` |
| `client_creds` | 客户端 ak/sk 列表 | 必填,至少一对 |
| `max_object_bytes` | 单对象大小上限(字节),PUT / UploadPart / Complete 总量三处强制;0 = 不限。冷池链路有单请求体积上限时(如 Cloudflare 隧道 100MB)应设置,否则超限对象永远卡在热池无法迁移 | `0` |

**pools**(可多个,名字唯一):

| 字段 | 说明 |
|---|---|
| `name` | 池名,被 `tiering.hot/cold` 引用 |
| `backend` | `local` 或 `s3` |
| `path` | local:数据目录 |
| `endpoint` / `region` / `bucket` / `ak` / `sk` | s3:远程服务配置;`bucket` 必填(prefix 模式),`region` 必填(Cloudflare R2 填 `auto`)|
| `insecure` / `timeout` | s3:跳过 TLS 校验 / 每请求超时 |

**tiering**:

| 字段 | 说明 | 默认 |
|---|---|---|
| `hot` | 接收写入的池,**必须恰好一个** | — |
| `cold` | 迁移目标池(round-robin),零个或多个 | — |
| `cold_after` | 热池资源 idle 多久算冷 | `168h` |
| `scan_interval` | 迁移循环周期(也兼临时文件清理) | `1h` |
| `max_hot_bytes` | 热池字节配额,超出按最久未访问驱逐;`0` = 不限 | `0` |
| `promote_on_access` | 冷读是否自动提升回热池 | `false` |

## 工作原理

- **写入**:字节流式写入热池临时 key 并同时算 sha256(带 `Content-MD5` 时先校验,不匹配删除临时字节并拒绝,不碰任何已存在状态)→ 已存在(id 命中)则丢弃临时字节、refcount++(同内容重传/自拷贝 net zero,不膨胀计数);新内容则重命名为内容 id、建资源行。新注册完成后,在**旧内容的锁下**释放旧映射引用,refcount 归零的内容从所有池清除
- **读取**:名字层解析出内容 id → 持有池直接服务 Range 请求 → 记录访问时间(去重内容取所有别名 key 访问的最大值)。池 miss 时自动探测其他池"自愈"(迁移中途崩溃的恢复路径)
- **迁移**:`RunOnce` 按资源粒度评估——idle 超过 `cold_after` 或超出热池配额的,按最久未访问排序迁往冷池(round-robin 选目标);写入热池的临时残留定期清理;`refs=0` 的孤儿字节(崩溃窗口遗留)由周期扫描自动回收
- **一致性**:名字/内容两级细粒度锁,任何释放/迁移/sweep 都在对应内容锁下进行并锁下 re-check——sweep 与并发重注册互斥,不可能误删刚注册的新字节;启动时按名字层重建引用计数(修复崩溃窗口残留的幻影引用);传输先拷贝后翻转索引再删源,读者永远读到完整字节

## 外部控制平面

代理**没有 HTTP 管理端口**。`state_dir/tier.db`(SQLite)就是全部状态和控制面:

- 查询随便读:数据表是内存状态的实时镜像,`v_cold_status` 视图直接给出每个资源的 idle 秒数
- 控制只写两张约定表:`control(k,v)` 运行时策略覆盖,`commands(seq,verb,arg)` 一次性强制操作;写完 `touch tier.db.ctl` 哨兵文件,代理毫秒级消费(兜底 60 秒 stat)
- 现成工具 `s3-admin`:`status` / `pause` / `resume` / `set --cold-after= --max-hot-bytes=` / `migrate` / `promote`

> 警告:不要直接 UPDATE/DELETE/INSERT `objects` / `resources` / `buckets` 表——代理内存 map 才是权威,任何这类改动会被下一笔业务写入静默覆盖。

详细协议见 **[CONTROL.md](CONTROL.md)**。

## 开发

```sh
go test -race -count=1 ./...
go vet ./...
```

回归测试约定:每个防御性/回归测试的 doc comment 都标注「发现背景」(Discovery background)——bug 如何被发现、修复方式是什么,见 `internal/tier/regression_test.go` 与 `internal/api/regression_test.go`。2026-08 全量审查的发现与修复清单见 **[REVIEW.md](REVIEW.md)**。

CI(`.github/workflows/ci.yml`)在每个 push/PR 上跑 gofmt 校验、vet、`-race` 测试和构建;打 `v*` 标签触发 Release 工作流,产出 linux(amd64/arm64)、windows(amd64)、darwin(arm64) 的 s3-proxy 与 s3-store 二进制。

## 已知限制

- 索引丢失重建后名字层不可恢复(池内字节保留、标记 refs=-1 不会被误删,但桶/key 名无法还原)——**建议定期备份 `state_dir`** 中的 `tier.db`
- 池内孤儿字节:`to.Put` 迁移/提升中断的残片分两类——**已落盘的 `<id>`**(无后缀,可能是活资源,只有索引能裁决)只能靠 `Rebuild` 重建时回收;`.tmp` 形态的残片(`tmp/` 下 32/64 位 hex 命名含 `.tmp`/`.meta.json` 后缀,以及本地池根目录级 `<id>.tmp`)由所有池(热+冷)的 24h 清扫兜底,按 mtime/LastModified 自动删除。清扫只匹配上述暂存形状:普通桶里对象名以 `.tmp` 结尾(如 `photos/raw.tmp`)不会被误删
- 独立部署的 s3-store 不跑清扫:中断 PUT 留下的 `bucket/key.tmp` 与真实对象名 `.tmp` 结尾的用户对象无法区分,为不误删后者,前者需人工清理
- 池内桶名 `tmp` 被内部暂存占用:名字形如 32/64 位小写 hex(或带 `.tmp`/`.meta.json` 后缀)的旧对象会被 24h 清扫当作暂存残留删除,请勿在 `tmp` 桶存放此类命名对象(本地与 S3 池同样适用)
- 无对象版本(覆盖即释放旧内容,最后一次引用消失即删除)
