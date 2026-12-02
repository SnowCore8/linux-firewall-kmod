package main

import (
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"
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

	// kernelCapacity 读内核封禁表容量（条）。为 nil 时不收敛预算；测试可注入替身。
	kernelCapacity func() (int, bool)
	// leaseClaimed 表示内核已确认本进程的租约。确认前下发只会被内核丢弃，
	// 而 Preloader 会把「已投递」记成「已生效」，确认后反而不补。
	leaseClaimed bool

	// pending 是最新一份待下发快照，syncWake 用于唤醒发送协程。
	//
	// 刷新回调不能直接调 Preloader.Sync：它阻塞到下发队列排空，18 万条按限速
	// 可到分钟级，会把刷新协程按在限速上，手工刷新的 HTTP 请求也跟着超时。
	// 这里只记录最新快照（全量语义下旧快照无意义），由专用协程串行下发，
	// 重复触发自然合并。
	pending  []threatfeeds.FeedEntry
	syncWake chan struct{}
	done     chan struct{}
	stopOnce sync.Once
	syncWG   sync.WaitGroup
}

func newPreloadRuntime(cfg *config.Config, mgr preloadFeeds, syncer threatfeeds.BanSyncer, logger *slog.Logger) *preloadRuntime {
	if logger == nil {
		logger = slog.Default()
	}
	rt := &preloadRuntime{
		mgr:            mgr,
		syncer:         syncer,
		cfg:            cfg,
		logger:         logger,
		kernelCapacity: readKernelBanCapacity,
		syncWake:       make(chan struct{}, 1),
		done:           make(chan struct{}),
	}
	// 无论开关如何都接线：hook 常驻，开关只决定当前有没有同步器可转发。
	mgr.SetPreloadHook(rt.Sync)
	mgr.SetPreloadStatsProvider(rt.Stats)
	rt.syncWG.Add(1)
	go rt.runSync()
	return rt
}

// Sync 是情报刷新完成后的回调：只登记最新快照并唤醒发送协程，不阻塞调用方。
func (rt *preloadRuntime) Sync(entries []threatfeeds.FeedEntry) {
	rt.mu.Lock()
	rt.pending = entries
	rt.mu.Unlock()
	select {
	case rt.syncWake <- struct{}{}:
	default: // 已有一个待处理唤醒，新快照已替换旧快照，不必重复唤醒
	}
}

// runSync 是唯一的下发协程：串行消化最新快照，替调用方承担限速带来的阻塞。
func (rt *preloadRuntime) runSync() {
	defer rt.syncWG.Done()
	for {
		select {
		case <-rt.done:
			return
		case <-rt.syncWake:
		}
		// 内层循环把期间新到的快照一并消化，不必再等一次唤醒。
		for {
			rt.mu.Lock()
			entries := rt.pending
			pre, claimed := rt.pre, rt.leaseClaimed
			rt.pending = nil
			rt.mu.Unlock()
			if entries == nil {
				break
			}
			// 租约确认前的下发会被内核丢弃，Preloader 却会记为已生效；确认后由
			// OnLeaseClaimed 用完整快照补一次，这里的快照直接丢弃。
			if pre != nil && claimed {
				pre.Sync(entries)
			}
		}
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

	// 预算不得超过内核封禁表能留给名单的份额：配错时名单会把表塞满，真实攻击
	// 封禁全部被拒（内核只递增 ban_table_full_rejects，不会腾位置）。
	configured := live.MaxEntries
	capacity := 0
	clamped := false
	if rt.kernelCapacity != nil {
		read, ok := rt.kernelCapacity()
		capacity = read
		clamped = clampPreloadBudget(&live, capacity, ok)
	}

	rt.mu.Lock()
	cur := rt.pre
	curCfg := rt.applied
	rt.mu.Unlock()

	// 参数与开关都没动：不重建。重载常伴随无关配置项的修改，每次重建都会撤销并
	// 重下几万条，留下数分钟的空窗。收敛告警也随之跳过：无关重载刷同一条日志
	// 只会掩盖真正新发生的收敛。
	if cur != nil && samePreloadConfig(curCfg, live) {
		return
	}

	if clamped && live.Enabled && rt.syncer != nil {
		rt.logger.Warn("前置名单预算超过内核封禁表可用容量，已收敛",
			"configured", configured, "capacity", capacity,
			"effective", live.MaxEntries, "reserved", capacity-live.MaxEntries)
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
	claimed := rt.leaseClaimed
	rt.mu.Unlock()
	// 租约确认前的下发会被内核丢弃，而 Preloader 会把它记成「已生效」，确认后
	// 不再重发——名单会永远停在 0 条。首次同步由 MarkLeaseClaimed 之后的
	// 快照同步承担（见 OnLeaseClaimed）；这里的补发只在确认后才真正下发。
	if claimed {
		rt.Sync(rt.mgr.Snapshot())
	}
}

// MarkLeaseClaimed 在内核确认租约后调用。
//
// 此前的 SetProtectedPorts、封禁等指令在注册前一律被丢弃，首次名单同步因此
// 推迟到这里；确认之后的热重载可以立即下发。
func (rt *preloadRuntime) MarkLeaseClaimed() {
	rt.mu.Lock()
	rt.leaseClaimed = true
	rt.mu.Unlock()
}

// Close 在进程退出时停掉同步器。revoke=false：内核模块可能仍在跑，条目保留到
// 下次启动的清理；热重载路径走 Apply 的撤销分支，不走这里。
func (rt *preloadRuntime) Close(revoke bool) {
	rt.mu.Lock()
	pre := rt.pre
	rt.pre = nil
	rt.mu.Unlock()

	// 先停同步器再等发送协程：发送协程可能正阻塞在 Preloader 的下发队列上，
	// 靠 Preloader.Close 关掉 stop 才能解开，顺序反过来就是死等。
	rt.stopOnce.Do(func() { close(rt.done) })
	if pre != nil {
		pre.Close(revoke)
	}
	rt.syncWG.Wait()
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

// readKernelBanCapacity 读取内核封禁表容量（模块参数 fw_max_ban_entries）。
// 模块未加载或参数不可读时返回 false，调用方保持配置原值。
func readKernelBanCapacity() (int, bool) {
	data, err := os.ReadFile("/sys/module/firewall/parameters/fw_max_ban_entries")
	if err != nil {
		return 0, false
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || v <= 0 {
		return 0, false
	}
	return v, true
}

// intelBudgetRatio 是前置名单允许占用的内核封禁表比例上限（4/5）。
//
// 余下容量留给真实攻击封禁：名单是长期常驻，攻击封禁是时效性事件，后者被名单
// 挤掉才是事故（内核只递增 ban_table_full_rejects，不会腾位置）。
const intelBudgetRatioNum, intelBudgetRatioDen = 4, 5

// clampPreloadBudget 把配置的名单预算收敛到内核容量之内，返回是否发生收敛。
// 模块参数读不到（ok=false）时不猜容量，保持配置原值。
func clampPreloadBudget(cfg *threatfeeds.PreloadConfig, capacity int, ok bool) bool {
	if !ok || capacity <= 0 {
		return false
	}
	budget := capacity * intelBudgetRatioNum / intelBudgetRatioDen
	if budget < 1 {
		budget = 1
	}
	if cfg.MaxEntries > budget {
		cfg.MaxEntries = budget
		return true
	}
	return false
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
