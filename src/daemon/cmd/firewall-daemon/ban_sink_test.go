package main

import (
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/bans"
)

// TestBanSinkDefersLedgerUntilConfirm 验证自动封禁的底账不再在下发前写入：
// InsertPending 只登记，ConfirmBan 才摘除登记（真正写库在 db 非空时才发生）。
func TestBanSinkDefersLedgerUntilConfirm(t *testing.T) {
	ip := "198.51.100.250"
	cache := bans.GlobalCache()
	cache.Remove(ip)
	defer cache.Remove(ip)

	s := &banSink{cache: cache, logger: slog.Default(), pending: make(map[string]bans.BanInfo)}
	now := time.Now().Unix()
	info := bans.BanInfo{
		IP: ip, PrefixLen: 32, JailName: "test", Reason: "test",
		BannedAt: now, ExpiresAt: now + 60,
	}

	if !s.InsertPending(info) {
		t.Fatalf("InsertPending 失败")
	}
	if len(s.pending) != 1 {
		t.Fatalf("登记表 = %d，期望 1", len(s.pending))
	}
	// 确认前不能有底账写入入口被调用：这里 db 为 nil，能验证的只有登记表状态。
	s.ConfirmBan(info, true)
	if len(s.pending) != 0 {
		t.Fatalf("确认后登记表仍为 %d，期望 0", len(s.pending))
	}
	s.ConfirmBan(info, false) // 重复确认必须是空操作

	cache.Remove(ip)
	if !s.InsertPending(info) {
		t.Fatalf("第二次 InsertPending 失败")
	}
	s.RollbackInsert(ip)
	if len(s.pending) != 0 {
		t.Fatalf("回滚后登记表仍为 %d，期望 0", len(s.pending))
	}
}

// 确认事件丢失时，待确认底账不能无限增长：超过保留期的登记在下一次插入时被清掉。
func TestBanSinkSweepsStalePending(t *testing.T) {
	cache := bans.NewActiveBanCache()
	s := &banSink{
		cache:     cache,
		logger:    slog.Default(),
		pending:   make(map[string]bans.BanInfo),
		pendingAt: make(map[string]time.Time),
	}

	stale := "198.51.100.201"
	s.pending[stale] = bans.BanInfo{IP: stale}
	s.pendingAt[stale] = time.Now().Add(-pendingLedgerTTL - time.Minute)

	fresh := "198.51.100.202"
	if !s.InsertPending(bans.BanInfo{IP: fresh, PrefixLen: 32}) {
		t.Fatal("新封禁应能登记")
	}
	if _, ok := s.pending[stale]; ok {
		t.Fatal("超过保留期的待确认登记没有被清理")
	}
	if _, ok := s.pending[fresh]; !ok {
		t.Fatal("新登记不应被清理")
	}
}

// 内核自决 / procfs 手工新增的封禁也要进底账；续期或重复回显不能重复记账。
func TestBanSinkConfirmRecordsKernelOriginatedBan(t *testing.T) {
	cache := bans.NewActiveBanCache()
	s := &banSink{
		cache:     cache,
		logger:    slog.Default(),
		pending:   make(map[string]bans.BanInfo),
		pendingAt: make(map[string]time.Time),
	}
	called := 0
	var noted netip.Addr
	s.noteBan = func(a netip.Addr) {
		called++
		noted = a
	}

	info := bans.BanInfo{IP: "203.0.113.77", JailName: "ddos", PrefixLen: 32}
	s.ConfirmBan(info, true)
	if called != 1 || noted.String() != info.IP {
		t.Fatalf("内核自决封禁未被记账：called=%d noted=%v", called, noted)
	}

	s.ConfirmBan(info, false) // 续期/重复回显
	if called != 1 {
		t.Fatalf("续期回显被重复记账：called=%d", called)
	}
}
