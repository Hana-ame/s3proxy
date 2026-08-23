# 2026-08 代码审查报告

针对 s3proxy 的逐文件深度审查(以下称「2026-08 review」)。所有发现均已在代码与回归测试中修复/固化;本报告是这批修复的完整清单,供后续维护者理解**每个防御性代码背后的坑**。

## 概述

- **范围**:全部源码(`internal/api`、`internal/tier`、`internal/store/*`、`cmd/*`)逐文件通读,重点路径做竞态推演与端到端验证。
- **方法**:代码审阅 + 并发/崩溃窗口推演 + 真实客户端(SDK)语义对照 + 每条修复配回归测试。
- **结论**:审查期间共修复 40+ 处问题,其中数据完整性级 11 处;现有 101 个测试中 46 个是本轮新增的 `TestReview*` 回归测试;`gofmt` / `go vet` / `go test -race` 全绿;工作区当前 diff(14 文件,+788/-112)尚未提交。

## 数据完整性(最高危)

| # | 现象 | 修复 | 回归测试 |
|---|---|---|---|
| 1 | **热池同时出现在冷池列表**:transfer 把对象"迁移"到它自己所在的池 → 目标 Put 覆盖唯一副本后 Delete 源,索引仍指向该池,读永久 404(实测数据丢失) | 启动配置校验 + `tier.New()` 拒绝 + `transfer` 内同池守卫(防御未来任何非受信调用方) | `TestReviewHotAlsoColdRejectedAtNew`、`TestReviewTransferSamePoolRefused` |
| 2 | **transfer 与 release 竞态**:拷贝完成前资源被释放,目标池留下无行、无 refcount、无回收路径的孤儿字节(每竞态一次泄漏) | 锁下 re-check,发现行消失则当场删除目标副本(并注释解释为何"等下次 sweep"的旧方案不成立) | `TestReviewTransferReleaseRaceOrphan` |
| 3 | **transfer 与并发重定向竞态**:行已被并发 Put/transfer 重指向,旧拷贝声称的"下次 refcount=0 时清理"在活跃 store 上永不发生 | 锁下 re-check;行已指向别处时删除 stray 副本(行指向目标池本身除外,避免删活副本) | `TestReviewTransferStrayCopyReclaimed` |
| 4 | **BadDigest 后删整对象**:旧代码先接受写入,API 层校验失败后把**整个对象**(含旧字节)删掉 | 写入前用 tee 同步校验,不匹配则丢弃临时字节,不碰任何已存在状态 | `TestReviewBadDigestKeepsOldObject`、`TestReviewBadDigestNoTierWrite` |
| 5 | **refcount 锁序错误**:内联块的释放/扫除在不同锁(新内容的锁)下读写行,且 sweep 完全无锁 → 并发下误删刚注册的字节 | 释放统一走 `releaseContent`(在**旧内容**的锁下 re-read 行),sweep 全程在内容锁下 | `TestReviewDeleteSweepRace`、`TestReviewOverwriteSweepRace`、`TestReviewConcurrentOverwriteSameKey` |
| 6 | **幻影引用**:名字层删除与内容释放之间崩溃 → refs>0 但无 key,字节永久滞留 | 启动按名字层重建 refcount(reconcile),修复崩溃窗口残留 | `TestReviewReconcileRefs` |
| 7 | **Rebuild 误删全部重建字节**:重建标记 refs=-1,若按普通行处理会被后续 sweep 当孤儿删掉 | refs=-1 行永久豁免扫除 | `TestReviewRebuildKeepsOrphanBytes`、`TestReviewRebuildMarkerSurvivesRestart` |
| 8 | **heal 缺失池 nil panic**:配置移除某池后,读路径引用 `allPools()` 里不存在的池 → panic | 读路径与 promote 都加池存在性检查,缺失池干净报错/跳过(行保留,下次读时 heal 重指向) | `TestReviewMissingPoolReadsHeal`、`TestReviewMissingPoolReadsFailCleanly`、`TestReviewHealDoesNotClobberRefcount` |
| 9 | **chunked PUT 存 0 字节**:`LimitReader(r, 0)` 对未知长度请求产生空 body,静默存了 0 字节 | MemStore/local/s3store 统一支持未知长度(chunked) | `TestReviewZeroByteObjectGet`、store_test |
| 10 | **chunked PUT 对 S3 池 Size=-1**:tier 把 `info.Size` 原样入库,-1 破坏 list/range/配额计算(本地池自行重算大小掩盖了问题) | s3store 服务端字节数不可信时重算 | 见 s3store 测试 |
| 11 | **空对象 range 请求 500**:`bytes=0-` 打到空 body 的服务端解析失败 | s3store 对空对象/空 range 边界检查(并注明测试替身太宽容掩盖了它) | `TestReviewZeroByteObjectGet` |

## 安全与输入校验

| 现象 | 修复 | 测试 |
|---|---|---|
| uploadId 未校验即拼进 `filepath.Join` → 路径穿越读写 `<stateDir>/uploads` 之外 | `validUploadID` 32-hex 形状门控,所有消费者(分片/列表/完成/中止)统一拦截 | `TestReviewUploadIDTraversalRejected` |
| 本地池 key 无守卫,`PUT /bucket/../etc/x` 可写穿数据目录(旧 s3-store 上游实测) | `validKey` 拒绝空段/穿越段 | `TestTraversalRejected` |
| 预签名 URL 的 expires 无界 → 手工构造的 URL"永久"有效,expires=0 也可重放 | 按 AWS 上限(7 天)与 ≥0 边界收紧 | sigv4_test |
| 未实现子资源(`?tagging`/`?acl`/`?policy`/`?cors`/`?lifecycle`/`?versions`…)在桶 GET 之外被静默忽略——PUT/DELETE 带这些参数会**真的执行**改名/删对象 | `hasUnimplementedSubresource` 门控桶 GET/PUT/DELETE 与对象 PUT/DELETE,统一 `NotImplemented` | `TestReviewSubresourceParamsNeverMutate` |
| 桶 GET 对不存在的桶返回空列表,掩盖拼错桶名 | 先 `HeadBucket`,缺失返回 `NoSuchBucket` | `TestReviewMissingBucketNoSuchBucket` |

## MD5 与 S3 语义

| 现象 | 修复 | 测试 |
|---|---|---|
| **Content-MD5 编码 bug**:hex 摘要与 base64 头直接比较,永远不等 → 所有带 Content-MD5 的 PUT/分片全部 `BadDigest`(boto3/aws-cli 大文件默认带) | RFC 1864:base64 解码后与 hex 比较 | `TestReviewCorrectContentMD5Accepted`、`TestReviewCorrectPartMD5Accepted` |
| 分片 MD5 校验在 `os.Rename` **之后**、失败时删 `partPath` → 毁掉该分片号的旧 `.bin`,manifest 还指向它,Complete 报 "staged part lost" | 校验在 rename 前;拒绝的请求不碰已有分片 | `TestReviewBadPartMD5KeepsOldPart` |
| Complete/ListParts 忽略 URL 里的 bucket/key → 用别的 key 也能完成上传并写到那个 key | 作用域校验(bucket/key 必须与发起时一致,否则 NoSuchUpload) | `TestReviewMultipartUploadScope`、`TestReviewListUploadsScopedToBucket` |
| 分片暂存无生命周期 → 中断上传的磁盘占用无限增长(实测几十 GB) | 24h 过期清理 + 每分钟节流 | `TestReviewStaleUploadCleanup` |
| 上传锁表 `map[string]*sync.Mutex` 永不回收 → 每个历史 uploadId 永久占一个互斥锁 | refcount 化锁表(等待者先 +refs 再阻塞,安全删除) | `TestReviewUploadLocksReclaimed`、`TestReviewLockTableReclaimsIdleEntries` |
| `max-keys=0`(工具探测空桶的惯用法)被 `<=0` 折叠成 1000 | 0 = 空页 | `TestReviewMaxKeysZeroEmptyPage` |
| 空段 key(`a//b`)、`%2F` 被路径切分弄丢;delimiter 分组产生 `dir/dir/` 前缀 | 空段保留、join 回原样 | `TestReviewEmptySegmentKeys` |
| virtual-host 带端口时误回退 path-style | 端口从 Host 头剥离再匹配 `base_host` | `TestReviewVhostResolvesWithPort` |
| `Range: bytes=b-a`(起点>终点)未走 416 分支 | 识别为 range 请求返回 416 | `TestReviewReversedRangeReturns416` |
| UploadPartCopy 源 body 从不关闭 → 每个分片复制泄漏一个 FD/连接 | 统一 defer Close | — |

## 分层引擎与生命周期

| 现象 | 修复 | 测试 |
|---|---|---|
| 冷读风暴:每个读各起一个 promote goroutine,各自整份拷字节 | `startPromote` singleflight,同一 id 并发读合并为一次传输,完成(成功/失败)后清标记允许重试 | `TestReviewPromoteSingleflight` |
| promote 继承请求 ctx → 客户端断开即中断迁移 | `context.WithoutCancel` | — |
| `RunOnce` 用 `context.Background()` → 卡死的冷池冻结整个迁移循环(后续 tick 排队) | 单趟 10 分钟超时 | — |
| 控制面读失败后 `autoOn` 停在旧值 → 维护窗口内 pause 失效、照常迁移 | 读失败 fail-safe 强制暂停,下次成功读恢复 | `TestReviewControlReadFailurePausesAuto` |
| `auto_enabled` 行被 DELETE 后 latch 停在上一次值 → "删除恢复默认"契约失效,永远暂停 | `autoEnabledSeen` 跟踪:无行 = 配置默认(启用) | `TestReviewControlAutoEnabledDeleteRestoresDefault` |
| 上传锁包住整个 body 流 → 慢客户端的多 GB PUT 阻塞全部后续操作 | 锁只覆盖注册/释放段 | — |
| 全新部署冷池桶未建,`EnsureBucket` 报错拒绝启动 | 启动时对所有池建 "data" 桶 | `TestReviewRebuildToleratesMissingPoolBucket` |
| DB 损坏重开(reopen)后语句未重新 prepare → 恢复的代理所有变更操作 500 | reopen 分支重新 prepare | `TestReviewCorruptDBRecoveryRepreparesStatements` |
| 桶的 created 时间每笔 Put 刷新 → 索引漂移 | 创建时写死(不可变) | — |
| 迁移循环把**清扫间隔**(可短至分钟)当暂存过期年龄 → 慢于该间隔的上传中途被删暂存文件 | 独立 `tmpCleanupAge = 24h`,mtime 新鲜即存活 | — |
| 暂存清扫形状判定演进:只匹配 `.tmp` 后缀 → 漏掉 finalize 后的 `tmp/<hex>`;改成仅 64-hex → 漏掉 tier 的 32-hex nonce | `store.IsTierTmpName` 统一形状门控:`tmp/<hex>`(±`.tmp`/`.meta.json`)+ 根目录 `<64hex>.tmp` | `TestRemoveStaleTempsStagingFiles`、`TestRemoveStaleTempsPromoteLeftover`、`TestRemoveStaleTempsFinalizedStaging` |
| 清扫只跑热池 → 冷池迁移残片(`<id>.tmp`)永久累积 | `tier.Run` 对所有池清扫 | `TestRunSweepsColdPools` |
| **独立部署 s3-store 旧的全目录清扫会误删用户 `foo.tmp` 对象**(残片 `bucket/key.tmp` 与之不可区分) | 独立部署不跑清扫,人工处理;README 记录 | — |
| 冷对象读、heal、touch、promoteOnAccess 相关既有路径 | 本轮逐路径复核(GetObject heal 重指向、promote 死锁史、transfer 尾部清理),未发现新问题 | — |

## 配置与部署

| 现象 | 修复 | 测试 |
|---|---|---|
| s3 池缺 region 时空值直达 SDK → R2 首个请求 403,报错不可读 | 启动校验必填(提示 R2 填 `auto`),`s3store.New` 兜底 us-east-1 | `TestValidateRequiresRegionForS3Pools` |
| per-bucket 模式与全局去重冲突(同一 id 需跨远程桶复制) | 配置校验拒绝,强制 prefix 模式 | — |
| 冷池重复条目使 round-robin 权重翻倍且掩盖意图 | 启动校验拒绝 | — |
| CreateBucket LocationConstraint 无条件携带 → 非 us-east-1 服务端拒绝 | 按服务端能力发送(`auto` 特判) | `TestS3EnsureBucketLocationConstraint` |
| 优雅停机 SIGINT 一次后无兜底(在途请求卡死则永不退出) | 二次信号强制退出 | cmd/s3-store 测试 |

## 本轮(工作区,未提交)修复

见上方「分层引擎与生命周期」末三条与「安全与输入校验」的 `TestReviewSubresourceParamsNeverMutate`;另含 README「功能报告」(对照代码逐条校正)与「已知限制」4 条。

## 验证过的非问题(排除清单)

这些点在审查中专门排查过,**结论是当前实现正确,无需改动**(记录以防重复排查):

- **Windows `os.Rename` 覆盖写**:Go 经 `MoveFileEx(MOVEFILE_REPLACE_EXISTING)` 实现,替换语义安全;GOOS=windows/darwin 交叉编译通过
- **SigV4 时钟偏移**:Authorization 头已有 ±15min skew 校验,预签名另有 expires+skew 上限
- **Rebuild 看不到 `.tmp` 残片**:`local.List` 过滤暂存后缀,重建不会把残片当活资源
- **列表分页**(v1/v2、max-keys、continuation-token)与 **multipart Complete 的 ETag 校验**:均正确
- **s3-store HTTP 适配器的 `DELETE bucket` RemoveAll**:`http.ServeMux` 会 301 掉含 `..` 的路径,且 `tier.DeleteBucket` 从不把删除传播到池(桶必须为空),无利用路径
- **控制面链路**(sentinel mtime 信号、`consumeControl`/`consumeCommands`/`execCommand`、`s3-admin` 只写约定两表):逐行复核无误
- **transfer 尾部清理**、**配额驱逐 LRU 排序**(同 LastAccess 按 id tie-break):复核无误

## 测试与约定

- 全部回归测试的 doc comment 标注「发现背景」(Discovery background):bug 如何被发现(代码审阅/竞态推演/写测试暴露)+ 修复方式,见 `internal/tier/regression_test.go` 与 `internal/api/regression_test.go`
- 本轮共新增 **46 个 `TestReview*` 回归测试**(tier 26 + api 17 + store/sigv4 3),当前全量 101 个测试
- 验证命令:`gofmt -l .` 无输出、`go vet ./...` 通过、`go test -race -count=1 ./...` 全绿

## 轮次历史

| 提交 | 内容 |
|---|---|
| `ce27d33` | MD5 语义、refcount/锁正确性、生命周期与穿越加固(最大一轮:+2274) |
| `885273b` | 热冷重叠数据丢失守卫、vhost 带端口、promote singleflight、multipart 作用域、max-keys=0、chunked MemStore |
| `9ec8640` | 上述两守卫的回归测试 |
| `b4854ff` | transfer 孤儿/stray 副本清理、桶 created 不可变、lifecycle/cors/policy 加固、region 无关 sigv4 |
| *(未提交)* | 清扫形状门控与全池化、独立部署清扫移除、子资源门控补全、s3-store 二次信号、README 功能报告 |
