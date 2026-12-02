package main

import (
	"log/slog"
	"slices"
	"sync"

	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/config"
	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/runtime"
	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/threatfeeds"
)

// preloadFeeds 是前置同步依赖的情报侧能力，*threatfeeds.FeedManager 满足。
type preloadFeeds interface {
	Snapshot() []threatfeeds.FeedEntry
	SetPreloadHook(func([]threatfeeds.FeedEntry))
	SetPreloadStatsProvider(func() threatfeeds.PreloadStats)
}

// preloadRuntime 托管前置名单同步器的生命周期。
//
// 同步器不能只在启动时装配一次：enabled、max_entries、min_confidence、sources、
// duration_secs、rate_per_sec 都可热重载，而同步器把参数固化在创建时（队列容量、
// 限速间隔）。只在启动时创建会让「先关后开」的重载完全静默——hook 从未接线，
// 日志里连一行「前置名单已同步」都没有，运维只能靠重启碰运气。
//
// Apply 在每次配置换入后调用：参数没变则不动（避免无关重载打断已下发的几万条），
// 参数变了则先撤销旧条目再按新参数重建并立即用缓存快照补一次同步——刷新周期是
// 24 小时，等它自己触发等于没生效。
type preloadRuntime struct {
	mu      sync.Mutex
	pre     *threatfeeds.Preloader
	applied threatfeeds.PreloadConfig
	mgr     preloadFeeds
	syncer  threatfeeds.BanSyncer
	cfg     *config.Config
	logger  *slog.Logger
}

func newPreloadRuntime(cfg *config.Config, mgr preloadFeeds, syncer threatfeeds.BanSyncer, logger *slog.Logger) *preloadRuntime {
	if logger == nil {
		logger = slog.Default()
	}
	rt := &preloadRuntime{mgr: mgr, syncer: syncer, cfg: cfg, logger: logger}
	// 无论开关如何都接线：hook 常驻，开关只决定当前有没有同步器可转发。
	mgr.SetPreloadHook(rt.Sync)
	mgr.SetPreloadStatsProvider(rt.Stats)
	return rt
}

// Sync 是情报刷新完成后的回调：转发给当前同步器；未开启时静默丢弃。
func (rt *preloadRuntime) Sync(entries []threatfeeds.FeedEntry) {
	rt.mu.Lock()
	pre := rt.pre
	rt.mu.Unlock()
	if pre != nil {
		pre.Sync(entries)
	}
}

// Stats 返回当前同步器读数；未开启时为零值（Enabled=false）。
func (rt *preloadRuntime) Stats() threatfeeds.PreloadStats {
	rt.mu.Lock()
	pre := rt.pre
	rt.mu.Unlock()
	if pre == nil {
		return threatfeeds.PreloadStats{}
	}
	return pre.Stats()
}

// Apply 把同步器对齐到当前活配置。启动、热重载与回滚共用这一个出口。
func (rt *preloadRuntime) Apply() {
	live := rt.liveConfig()

	rt.mu.Lock()
	cur := rt.pre
	curCfg := rt.applied
	rt.mu.Unlock()

	// 参数与开关都没动：不重建。重载常伴随无关配置项的修改，每次重建都会撤销并
	// 重下几万条，留下数分钟的空窗。
	if cur != nil && samePreloadConfig(curCfg, live) {
		return
	}

	// 旧同步器必须先停再建新的：两个 worker 同跑会让下发票据互相覆盖。撤销是
	// 同步的——若让它在后台与新建的 Sync 交错，撤销可能落在新条目之后把它们删掉。
	if cur != nil {
		rt.mu.Lock()
		rt.pre = nil
		rt.mu.Unlock()
		cur.Close(true)
	}

	if !live.Enabled || rt.syncer == nil {
		rt.mu.Lock()
		rt.applied = live
		rt.mu.Unlock()
		return
	}

	np := threatfeeds.NewPreloader(live, rt.syncer, rt.logger)
	rt.mu.Lock()
	rt.pre = np
	rt.applied = live
	rt.mu.Unlock()
	go np.Sync(rt.mgr.Snapshot())
}

// Close 在进程退出时停掉同步器。revoke=false：内核模块可能仍在跑，条目保留到
// 下次启动的清理；热重载路径走 Apply 的撤销分支，不走这里。
func (rt *preloadRuntime) Close(revoke bool) {
	rt.mu.Lock()
	pre := rt.pre
	rt.pre = nil
	rt.mu.Unlock()
	if pre != nil {
		pre.Close(revoke)
	}
}

// liveConfig 在配置读锁内取一份 preload 段快照（Sources 一并复制，避免别名）。
func (rt *preloadRuntime) liveConfig() threatfeeds.PreloadConfig {
	config.RLockConfig()
	defer config.RUnlockConfig()
	p := rt.cfg.ThreatFeeds.Preload
	return threatfeeds.PreloadConfig{
		Enabled:       p.Enabled,
		MaxEntries:    p.MaxEntries,
		MinConfidence: p.MinConfidence,
		Sources:       append([]string(nil), p.Sources...),
		DurationSecs:  p.DurationSecs,
		RatePerSec:    p.RatePerSec,
	}
}

func samePreloadConfig(a, b threatfeeds.PreloadConfig) bool {
	return a.Enabled == b.Enabled &&
		a.MaxEntries == b.MaxEntries &&
		a.MinConfidence == b.MinConfidence &&
		a.DurationSecs == b.DurationSecs &&
		a.RatePerSec == b.RatePerSec &&
		slices.Equal(a.Sources, b.Sources)
}

// preloadAwareReloader 在文件重载/回滚成功后驱动前置同步器对齐新配置。
//
// 重载器在配置写锁内换入 cfg、返回时已释放锁，所以回调可以直接读活配置。
// 回滚同样要驱动：SIGUSR1 会恢复旧的 preload 段，同步器不跟着回退就是。
type preloadAwareReloader struct {
	runtime.ConfigReloader
	onApplied func()
}

func (r preloadAwareReloader) Reload(cfg *config.Config) error {
	if err := r.ConfigReloader.Reload(cfg); err != nil {
		return err
	}
	if r.onApplied != nil {
		r.onApplied()
	}
	return nil
}

func (r preloadAwareReloader) Rollback(cfg *config.Config) error {
	if err := r.ConfigReloader.Rollback(cfg); err != nil {
		return err
	}
	if r.onApplied != nil {
		r.onApplied()
	}
	return nil
}
