package main

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/config"
	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/threatfeeds"
)

// fakePreloadFeeds 是 preloadFeeds 的替身：快照固定，hook/stats 可回调。
type fakePreloadFeeds struct {
	mu    sync.Mutex
	snap  []threatfeeds.FeedEntry
	hook  func([]threatfeeds.FeedEntry)
	stats func() threatfeeds.PreloadStats
}

func (f *fakePreloadFeeds) Snapshot() []threatfeeds.FeedEntry {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.snap
}

func (f *fakePreloadFeeds) SetPreloadHook(hook func([]threatfeeds.FeedEntry)) {
	f.mu.Lock()
	f.hook = hook
	f.mu.Unlock()
}

func (f *fakePreloadFeeds) SetPreloadStatsProvider(fn func() threatfeeds.PreloadStats) {
	f.mu.Lock()
	f.stats = fn
	f.mu.Unlock()
}

// fire 模拟一次「情报源刷新完成」。
func (f *fakePreloadFeeds) fire() {
	f.mu.Lock()
	hook := f.hook
	entries := f.snap
	f.mu.Unlock()
	if hook != nil {
		hook(entries)
	}
}

// fakeSyncer 记录下发与撤销次数。
type fakeSyncer struct {
	mu     sync.Mutex
	bans   int
	unbans int
}

func (s *fakeSyncer) Ban(netip.Addr, uint8, uint32, string) error {
	s.mu.Lock()
	s.bans++
	s.mu.Unlock()
	return nil
}

func (s *fakeSyncer) Unban(netip.Addr, uint8) error {
	s.mu.Lock()
	s.unbans++
	s.mu.Unlock()
	return nil
}

func (s *fakeSyncer) counts() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bans, s.unbans
}

func waitPreload(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("等待超时: %s", what)
}

func preloadTestConfig(enabled bool) *config.Config {
	cfg := config.Default()
	cfg.ThreatFeeds.Preload = config.ThreatFeedsPreloadConfig{
		Enabled:       enabled,
		MaxEntries:    100,
		MinConfidence: 0.8,
		RatePerSec:    1000,
	}
	return &cfg
}

// 开启即下发：启动时关闭、热重载打开的场景必须立刻生效，不能等 24 小时刷新周期。
func TestPreloadRuntimeEnableOnApply(t *testing.T) {
	cfg := preloadTestConfig(false)
	feeds := &fakePreloadFeeds{snap: []threatfeeds.FeedEntry{{
		IP:         netip.MustParsePrefix("203.0.113.7/32"),
		Source:     "ipsum",
		Confidence: 0.9,
	}}}
	sink := &fakeSyncer{}
	rt := newPreloadRuntime(cfg, feeds, sink, nil)
	// 热重载发生在启动流程之后，此时租约已确认。
	rt.MarkLeaseClaimed()
	defer rt.Close(false)

	// 关闭状态：hook 已接线但不下发
	rt.Apply()
	feeds.fire()
	time.Sleep(30 * time.Millisecond)
	if bans, _ := sink.counts(); bans != 0 {
		t.Fatalf("关闭时不应下发，实际 %d 条", bans)
	}
	if rt.Stats().Enabled {
		t.Fatal("关闭时 Stats 应为零值")
	}

	// 打开后 Apply：立即用缓存快照补一次同步
	config.LockConfig()
	cfg.ThreatFeeds.Preload.Enabled = true
	config.UnlockConfig()
	rt.Apply()
	waitPreload(t, "打开后首次下发", func() bool {
		bans, _ := sink.counts()
		return bans == 1
	})

	// 参数未变再 Apply：不重建、不重复下发
	rt.Apply()
	time.Sleep(30 * time.Millisecond)
	if bans, unbans := sink.counts(); bans != 1 || unbans != 0 {
		t.Fatalf("参数未变不应重建: bans=%d unbans=%d", bans, unbans)
	}
}

// 关闭即撤销：热重载关掉 preload 必须把已下发条目收回，否则「关掉」关不掉。
func TestPreloadRuntimeDisableRevokes(t *testing.T) {
	cfg := preloadTestConfig(true)
	feeds := &fakePreloadFeeds{snap: []threatfeeds.FeedEntry{{
		IP:         netip.MustParsePrefix("198.51.100.9/32"),
		Source:     "ipsum",
		Confidence: 0.9,
	}}}
	sink := &fakeSyncer{}
	rt := newPreloadRuntime(cfg, feeds, sink, nil)
	// 热重载发生在启动流程之后，此时租约已确认。
	rt.MarkLeaseClaimed()
	defer rt.Close(false)

	rt.Apply()
	waitPreload(t, "首次下发", func() bool {
		bans, _ := sink.counts()
		return bans == 1
	})

	config.LockConfig()
	cfg.ThreatFeeds.Preload.Enabled = false
	config.UnlockConfig()
	rt.Apply()
	waitPreload(t, "关闭后撤销", func() bool {
		_, unbans := sink.counts()
		return unbans == 1
	})

	// 撤销后 hook 仍接线，但不得再下发
	feeds.fire()
	time.Sleep(30 * time.Millisecond)
	if bans, _ := sink.counts(); bans != 1 {
		t.Fatalf("关闭后 hook 不应下发，实际 %d 条", bans)
	}
}

// 参数变化即重建：新预算/新速率必须换掉旧同步器。
func TestPreloadRuntimeRateChangeRebuilds(t *testing.T) {
	cfg := preloadTestConfig(true)
	feeds := &fakePreloadFeeds{snap: []threatfeeds.FeedEntry{{
		IP:         netip.MustParsePrefix("192.0.2.44/32"),
		Source:     "ipsum",
		Confidence: 0.9,
	}}}
	sink := &fakeSyncer{}
	rt := newPreloadRuntime(cfg, feeds, sink, nil)
	rt.MarkLeaseClaimed()
	defer rt.Close(false)

	rt.Apply()
	waitPreload(t, "首次下发", func() bool {
		bans, _ := sink.counts()
		return bans == 1
	})

	config.LockConfig()
	cfg.ThreatFeeds.Preload.RatePerSec = 2000
	config.UnlockConfig()
	rt.Apply()
	// 先撤销旧条目，再按新同步器重新下发
	waitPreload(t, "参数变化后重建", func() bool {
		bans, unbans := sink.counts()
		return bans == 2 && unbans == 1
	})
}

// 预算必须按内核容量收敛：名单占满封禁表后，真实攻击封禁会被内核直接拒绝。
func TestClampPreloadBudget(t *testing.T) {
	cfg := threatfeeds.PreloadConfig{MaxEntries: 190000}
	if !clampPreloadBudget(&cfg, 65535, true) {
		t.Fatal("超预算时必须发生收敛")
	}
	if cfg.MaxEntries != 52428 {
		t.Fatalf("收敛后 max_entries = %d，期望 52428", cfg.MaxEntries)
	}

	cfg = threatfeeds.PreloadConfig{MaxEntries: 20000}
	if clampPreloadBudget(&cfg, 65535, true) || cfg.MaxEntries != 20000 {
		t.Fatalf("未超预算时不应改动: %+v", cfg)
	}

	cfg = threatfeeds.PreloadConfig{MaxEntries: 190000}
	if clampPreloadBudget(&cfg, 0, false) || cfg.MaxEntries != 190000 {
		t.Fatalf("读不到容量时不得猜: %+v", cfg)
	}
}

// 租约确认前不得下发：内核会丢弃，而 Preloader 会把「已投递」记成「已生效」，
// 确认后反而不再重发。
func TestPreloadRuntimeWaitsForLease(t *testing.T) {
	cfg := preloadTestConfig(true)
	feeds := &fakePreloadFeeds{snap: []threatfeeds.FeedEntry{{
		IP:         netip.MustParsePrefix("203.0.113.20/32"),
		Source:     "ipsum",
		Confidence: 0.9,
	}}}
	sink := &fakeSyncer{}
	rt := newPreloadRuntime(cfg, feeds, sink, nil)
	rt.kernelCapacity = func() (int, bool) { return 0, false }
	defer rt.Close(false)

	rt.Apply()
	time.Sleep(50 * time.Millisecond)
	if bans, _ := sink.counts(); bans != 0 {
		t.Fatalf("租约确认前不应下发，实际 %d 条", bans)
	}

	// 组合根在 OnLeaseClaimed 里先标记再补一次快照同步。
	rt.MarkLeaseClaimed()
	rt.Sync(feeds.Snapshot())
	waitPreload(t, "确认后的首次下发", func() bool {
		bans, _ := sink.counts()
		return bans == 1
	})
}

// 预算按内核容量收敛后，读侧看到的是实际生效值。
func TestPreloadRuntimeClampsBudgetToCapacity(t *testing.T) {
	cfg := preloadTestConfig(true)
	cfg.ThreatFeeds.Preload.MaxEntries = 100
	feeds := &fakePreloadFeeds{snap: []threatfeeds.FeedEntry{{
		IP:         netip.MustParsePrefix("198.51.100.20/32"),
		Source:     "ipsum",
		Confidence: 0.9,
	}}}
	rt := newPreloadRuntime(cfg, feeds, &fakeSyncer{}, nil)
	// 容量 50 条时名单预算收敛到 40（4/5），留给真实封禁 10 条。
	rt.kernelCapacity = func() (int, bool) { return 50, true }
	defer rt.Close(false)

	rt.Apply()
	waitPreload(t, "同步器就绪", func() bool { return rt.Stats().Enabled })
	if got := rt.Stats().MaxEntries; got != 40 {
		t.Fatalf("生效预算 = %d，期望 40", got)
	}
}

// slowSyncer 每次下发阻塞一段时间，模拟限速下发。
type slowSyncer struct {
	fakeSyncer
	delay time.Duration
}

func (s *slowSyncer) Ban(addr netip.Addr, prefix uint8, secs uint32, reason string) error {
	time.Sleep(s.delay)
	return s.fakeSyncer.Ban(addr, prefix, secs, reason)
}

func (s *slowSyncer) Unban(addr netip.Addr, prefix uint8) error {
	time.Sleep(s.delay)
	return s.fakeSyncer.Unban(addr, prefix)
}

// 刷新回调不得被限速下发阻塞：Sync 会阻塞到队列排空，直接接线会把刷新协程
// （以及手工刷新的 HTTP 请求）按在限速上；回调只登记快照，下发交给专用协程。
func TestPreloadRuntimeSyncDoesNotBlockCaller(t *testing.T) {
	cfg := preloadTestConfig(true)
	entries := make([]threatfeeds.FeedEntry, 0, 8)
	for i := 0; i < 8; i++ {
		entries = append(entries, threatfeeds.FeedEntry{
			IP:         netip.MustParsePrefix(fmt.Sprintf("203.0.113.%d/32", i+1)),
			Source:     "ipsum",
			Confidence: 0.9,
		})
	}
	feeds := &fakePreloadFeeds{snap: entries}
	sink := &slowSyncer{delay: 40 * time.Millisecond}
	rt := newPreloadRuntime(cfg, feeds, sink, nil)
	rt.MarkLeaseClaimed()
	defer rt.Close(false)
	// Apply 自己会排一次快照，先等它消化完再量回调耗时。
	rt.Apply()
	waitPreload(t, "Apply 后的首次下发", func() bool {
		bans, _ := sink.counts()
		return bans == len(entries)
	})

	// 回调返回后仍要真的发下去：换一份快照（差集只多一条）再触发。
	feeds.mu.Lock()
	feeds.snap = append(feeds.snap, threatfeeds.FeedEntry{
		IP:         netip.MustParsePrefix("203.0.113.100/32"),
		Source:     "ipsum",
		Confidence: 0.9,
	})
	feeds.mu.Unlock()

	start := time.Now()
	feeds.fire()
	if elapsed := time.Since(start); elapsed > 40*time.Millisecond {
		t.Fatalf("回调被下发阻塞了 %v：应只登记快照并立即返回", elapsed)
	}
	waitPreload(t, "回调后的下发", func() bool {
		bans, _ := sink.counts()
		return bans == len(entries)+1
	})
}

// fakeReloader 是 runtime.ConfigReloader 的替身。
type fakeReloader struct {
	err  error
	call int
}

func (f *fakeReloader) Reload(*config.Config) error {
	f.call++
	return f.err
}

func (f *fakeReloader) Rollback(*config.Config) error {
	f.call++
	return f.err
}

// 重载/回滚成功才驱动前置同步器；失败时 cfg 已被重载器回滚，不能跟着动。
func TestPreloadAwareReloaderDrivesOnSuccess(t *testing.T) {
	applied := 0
	onApplied := func() { applied++ }

	ok := preloadAwareReloader{ConfigReloader: &fakeReloader{}, onApplied: onApplied}
	if err := ok.Reload(&config.Config{}); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if applied != 1 {
		t.Fatalf("成功后应驱动一次，实际 %d", applied)
	}

	bad := preloadAwareReloader{
		ConfigReloader: &fakeReloader{err: errors.New("boom")},
		onApplied:      onApplied,
	}
	if err := bad.Rollback(&config.Config{}); err == nil {
		t.Fatal("回滚失败应返回错误")
	}
	if applied != 1 {
		t.Fatalf("失败时不应驱动，实际 %d", applied)
	}
}
