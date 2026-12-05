package tier

// 验收用例（审计清单阶段 2 / s3proxy）：index 写入失败时，内存里的 resRow
// 必须保持与 SQLite 一致。历史实现是先改内存再写库（write-ahead-in-memory），
// 写库失败时内存已经漂移到新值，进程内看到的 Pool/Refs 与重启后读回来的
// 值分裂，分层迁移会显示"已迁移"但重启后回到热池。
//
// 注入方式：put 完成后关闭 *sql.DB，后续 upRes.Exec 必然返回
// "sql: database is closed"，从而走到失败分支。

import (
	"context"
	"testing"
)

func TestReconcileRefsKeepsMemoryRowWhenIndexWriteFails(t *testing.T) {
	tier, _, _, _ := newTestTier(t, Config{Hot: "hot", Cold: []string{"cold"}})
	e := put(t, tier, "bkt", "k", "payload")

	// rebuild 之后 refcount 不可知，真实状态就是 -1
	tier.mu.Lock()
	tier.res[e.ID].Refs = -1
	tier.mu.Unlock()

	if err := tier.db.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}

	if err := tier.reconcileRefs(); err == nil {
		t.Fatal("expected reconcileRefs to surface the index write failure")
	}

	tier.mu.RLock()
	got := tier.res[e.ID].Refs
	tier.mu.RUnlock()
	if got != -1 {
		t.Fatalf("内存行在写盘失败后被改成 Refs=%d，与 DB 里的 -1 分裂", got)
	}
}

func TestTransferKeepsMemoryPoolWhenIndexWriteFails(t *testing.T) {
	tier, hot, cold, _ := newTestTier(t, Config{Hot: "hot", Cold: []string{"cold"}})
	e := put(t, tier, "bkt", "k", "payload")

	if err := tier.db.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}

	err := tier.transfer(context.Background(), e.ID, hot, cold)
	if err == nil {
		t.Fatal("expected transfer to surface the index write failure")
	}

	tier.mu.RLock()
	got := tier.res[e.ID].Pool
	tier.mu.RUnlock()
	if got != "hot" {
		t.Fatalf("内存行的 Pool 被改成 %q，DB 里仍是 hot：重启后会显示对象凭空回到热池", got)
	}
}
