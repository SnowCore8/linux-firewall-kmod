package persist

import (
	"testing"
	"time"
)

// 恢复任务只改分数，不该刷新活动时间：清理调度器按 last_updated 判留存期。
func TestRecoverReputationKeepsActivityTimestamp(t *testing.T) {
	db := newTestDB(t)
	ip := "198.51.100.7"
	if err := db.RecordFailure(ip, 50, 5); err != nil {
		t.Fatalf("写入信誉分失败: %v", err)
	}

	old := time.Now().Add(-48 * time.Hour).Unix()
	if _, err := db.conn.Exec(
		`UPDATE ip_reputation SET last_updated = ?, last_failure = ? WHERE ip = ?`,
		old, old, ip,
	); err != nil {
		t.Fatalf("改写时间戳失败: %v", err)
	}

	if _, err := db.RecoverReputation(1, 100); err != nil {
		t.Fatalf("恢复信誉分失败: %v", err)
	}

	rep, err := db.GetIPReputation(ip)
	if err != nil || rep == nil {
		t.Fatalf("读取信誉分失败: rep=%v err=%v", rep, err)
	}
	if rep.LastUpdated != old {
		t.Errorf("恢复把 last_updated 从 %d 改成 %d，留存期会被无限延长", old, rep.LastUpdated)
	}
	if rep.Score != 51 {
		t.Errorf("恢复后分数 = %d，期望 51", rep.Score)
	}
}
