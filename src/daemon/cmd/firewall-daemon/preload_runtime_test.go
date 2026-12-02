package main

import (
	"errors"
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
