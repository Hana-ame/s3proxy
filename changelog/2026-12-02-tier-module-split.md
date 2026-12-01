# 2026-12-02 — `tier.go` 按职责拆成三个文件，孤儿资源回收补齐

> 纯结构重整 + 一处文档纠偏，无对外 API 变化。`internal/tier/tier.go` 从 **2538 行**降到 **1849 行**。

## 变更（Changed）

`tier.go` 原本把「对象/内容双层存储」「冷热迁移」「外部控制面」三件事塞在一个文件里，改任何一处都要在 2.5k 行里定位。按职责切成三个同包文件：

| 文件 | 行数 | 职责 |
| --- | --- | --- |
| [`tier.go`](../internal/tier/tier.go) | 1849 | 核心：`PutObject` / `GetObject` / `CopyObject` / `DeleteObject` / `ListObjects` / 桶操作、`releaseContent` / `reconcileRefs` / `sweepOrphans`、touch 批量落盘、`heal` |
| [`tier_migrate.go`](../internal/tier/tier_migrate.go) | 407 | 冷热迁移：`Run` / `RunOnce` / `nextCold` / `startPromote` / `promote` / `transfer` |
| [`tier_control.go`](../internal/tier/tier_control.go) | 307 | 外部控制面：`pollControl` / `consumeControl` / `consumeCommands` / `execCommand` / `resolveCommandID` / sentinel 文件 mtime 监视 |

三个文件合计 2563 行，比拆分前多 25 行——多出的部分是 `tier_migrate.go` / `tier_control.go` 各自的 `package` 声明、`import` 块与段落注释，**没有逻辑重复**。

* 三个文件都在 `package tier` 内，符号可见性、初始化顺序、`sync.Once` 语义全部不变，**没有任何 import 路径需要改**。
* `overrides` 结构体与 `promoteOnAccess()` / `coldAfter()` / `maxHotBytes()` 三个控制覆盖读取函数留在 `tier.go`（它们被核心路径直接调用），控制面的"写入侧"才在 `tier_control.go`。

## 文档纠偏（Docs）

[`CONTROL.md`](../CONTROL.md) 原文：

> `resources.refs` 归零且名字层无引用的资源是**孤儿**,当前版本不会自动回收(见"已知限制")。

已过时。`sweepOrphans()` 由 `RunOnce()` 定期调用，在内容锁保护下回收 `refs == 0` 行的物理字节；`refs = -1`（索引重建标记）**永久豁免**——它的引用数不可知，扫掉就等于删掉唯一副本。CONTROL.md 已改为这一表述。

## 验证（Verification）

* `GOTOOLCHAIN=go1.26.8 go build ./...`、`go vet ./...`、`go test -race -count=1 ./...` 全绿。
* `gofmt -l .` 无输出。
* `internal/tier` 测试 **2.7s（无 race）/ 5.6s（-race）** 全过，覆盖 `TestReviewOrphanSweepRace` 等并发回收用例。

## 注意事项与边界（Caveats）

- **拆分不改变并发模型**：`t.mu` 仍是单把全局锁，`lockKey()` 仍是按内容 id 的细粒度锁。文件变多不等于锁变细。
- **`sweepOrphans` 的删除发生在内容锁内**：这是刻意的（见 `releaseContent` 的长注释）。把 `sweepAll` 移到锁外会重新打开与「同内容重新注册」的竞态，别为了"缩短临界区"改回去。
- **`refs = -1` 是数据，不是注释**：任何"顺手把 -1 归零"的清理逻辑都会在下次 `sweepOrphans` 时把重建出来的字节全部删光。`reconcileRefs()` 里对 `Refs < 0` 的分支就是为此存在的。