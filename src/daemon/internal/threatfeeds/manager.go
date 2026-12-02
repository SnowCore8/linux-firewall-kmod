package threatfeeds

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/threatfeeds/sources"
)

// FeedEntry 是情报条目（从 sources 包别名导入以避免循环）。
type FeedEntry = sources.FeedEntry

// FeedSource 定义情报源接口。
type FeedSource = sources.FeedSource

// FeedManager 管理所有情报源的拉取、解析、聚合与缓存。
//
// 设计目标：
//   - 并发拉取：多个源并行刷新，总耗时取最慢源
//   - 错误隔离：单个源失败不影响其他源
//   - 性能隔离：刷新在后台 goroutine，不阻塞主判定链路
//   - 可观测：每个源的状态、错误、条目数可查询
//   - 熔断器：连续失败超过阈值的源自动暂停刷新，冷却期后恢复
type FeedManager struct {
	cfg       Config
	sources   []FeedSource
	cache     *FeedCache
	scheduler *Scheduler
	http      *HTTPClient
	// disk 是每个源最近一次成功拉取的原文缓存；配置 cache_dir 为空时为 nil。
	disk *diskCache

	mu         sync.RWMutex
	lastUpdate time.Time
	stats      map[string]*SourceStats
	// preloadHook 在每次刷新合并完成后收到整份缓存快照，由组合根接到
	// 前置同步器。当时不持 m.mu 调用，避免回调阻塞面板读统计。
	preloadHook func([]FeedEntry)
	// preloadStatsFn 是面板读数的来源；未开启前置同步时为 nil。
	preloadStatsFn func() PreloadStats

	// refreshMu 串行化整轮刷新：定时器与「立即同步」接口可能同时触发，
	// 两轮并行会让同一源的统计（连续失败、熔断计时、条目数）互相覆盖。
	refreshMu sync.Mutex

	ctx    context.Context
	cancel context.CancelFunc
}

// SourceStats 是单个源的统计信息。
type SourceStats struct {
	Name                string
	Enabled             bool
	LastUpdate          time.Time
	EntryCount          int
	Error               error
	RefreshCount        uint64
	ErrorCount          uint64
	ConsecutiveFailures int
	CircuitBrokenUntil  time.Time
}

// NewFeedManager 创建新的情报管理器。
func NewFeedManager(cfg Config) (*FeedManager, error) {
	if !cfg.Enabled {
		return nil, nil // 未启用时返回 nil
	}

	// 熔断器默认值兜底：配置未给出时使用合理默认
	if cfg.FailureThreshold <= 0 {
		cfg.FailureThreshold = 3
	}
	if cfg.CooldownDuration <= 0 {
		cfg.CooldownDuration = 1 * time.Hour
	}

	ctx, cancel := context.WithCancel(context.Background())

	mgr := &FeedManager{
		cfg:       cfg,
		cache:     NewFeedCache(),
		http:      NewHTTPClient(cfg.HTTPTimeout, cfg.MaxRetries),
		disk:      newDiskCache(cfg.CacheDir),
		stats:     make(map[string]*SourceStats),
		ctx:       ctx,
		cancel:    cancel,
		scheduler: NewScheduler(cfg.RefreshInterval, 30*time.Minute), // 30 分钟抖动
	}

	// 构建源适配器
	var unknown []string
	for _, srcCfg := range cfg.Sources {
		if !srcCfg.Enabled {
			continue
		}
		src, err := mgr.buildSource(srcCfg)
		if err != nil {
			// 源名写错只丢这一个源：装配失败会让整个子系统下线（接口全 503、
			// 判定层失去情报），代价远大于少一个源。
			unknown = append(unknown, srcCfg.Name)
			slog.Warn("跳过无法装配的情报源", "source", srcCfg.Name, "error", err)
			continue
		}
		mgr.sources = append(mgr.sources, src)
		mgr.stats[srcCfg.Name] = &SourceStats{
			Name:    srcCfg.Name,
			Enabled: true,
		}
	}

	// 有配置却一个都没装配成功时仍按失败处理，让装配问题在启动日志里显性化
	if len(mgr.sources) == 0 && len(unknown) > 0 {
		cancel()
		return nil, fmt.Errorf("no usable threat feeds, unknown source config: %v", unknown)
	}

	return mgr, nil
}

// buildSource 根据配置构建源适配器。
func (m *FeedManager) buildSource(cfg SourceConfig) (FeedSource, error) {
	switch cfg.Name {
	case "ipsum":
		return sources.NewIpsumSource(cfg.URL, cfg.Category, cfg.Confidence), nil
	case "firehol_level1", "firehol":
		return sources.NewFireHOLSource(cfg.Name, cfg.URL, cfg.Category, cfg.Confidence), nil
	case "dshield":
		return sources.NewDShieldSource(cfg.URL, cfg.Category, cfg.Confidence), nil
	case "blocklist_de":
		return sources.NewBlocklistSource(cfg.URL, cfg.Category, cfg.Confidence), nil
	case "feodo":
		return sources.NewFeodoSource(cfg.URL, cfg.Category, cfg.Confidence), nil
	default:
		return nil, fmt.Errorf("未知的情报源: %s", cfg.Name)
	}
}

// isCircuitBroken 检查指定源是否处于熔断冷却期。
// 调用方必须持有 m.mu 的读锁或写锁。
func (m *FeedManager) isCircuitBroken(name string) bool {
	stats, ok := m.stats[name]
	if !ok {
		return false
	}
	if stats.CircuitBrokenUntil.IsZero() {
		return false
	}
	return time.Now().Before(stats.CircuitBrokenUntil)
}

// resetExpiredCircuitBreakers 清除已过冷却期的源熔断状态，使其可重新触发。
// 调用方必须持有写锁。
func (m *FeedManager) resetExpiredCircuitBreakers() {
	now := time.Now()
	for _, stats := range m.stats {
		if !stats.CircuitBrokenUntil.IsZero() && !now.Before(stats.CircuitBrokenUntil) {
			stats.CircuitBrokenUntil = time.Time{}
			stats.ConsecutiveFailures = 0
		}
	}
}

// RefreshAll 并发刷新所有源。
//
// 熔断器：调度前检查每个源的熔断状态，处于冷却期内的源跳过本轮刷新，
// 冷却期过后自动恢复尝试。
func (m *FeedManager) RefreshAll(ctx context.Context) error {
	if len(m.sources) == 0 {
		return nil
	}
	if !m.enabled() {
		return nil
	}
	m.refreshMu.Lock()
	defer m.refreshMu.Unlock()

	// 派生子上下文：RefreshAll 返回时取消所有 worker 的 HTTP 请求，
	// 避免调用方提前退出时 worker 因网络超时仍阻塞在 fetch 上导致 goroutine 泄漏。
	workerCtx, cancelWorkers := context.WithCancel(ctx)
	defer cancelWorkers()

	// 清除已过冷却期的熔断状态，使持续失败的源可重新触发熔断
	m.mu.Lock()
	m.resetExpiredCircuitBreakers()
	m.mu.Unlock()

	var wg sync.WaitGroup
	results := make(chan RefreshResult, len(m.sources))

	for _, src := range m.sources {
		// 熔断检查：冷却期内的源跳过刷新
		m.mu.RLock()
		broken := m.isCircuitBroken(src.Name())
		m.mu.RUnlock()

		if broken {
			slog.Debug("情报源处于熔断冷却期，跳过本轮刷新",
				"source", src.Name())
			continue
		}

		wg.Add(1)
		go func(s FeedSource) {
			defer wg.Done()
			result := m.refreshOne(workerCtx, s)
			results <- result
		}(src)
	}

	// 等待所有 goroutine 完成后关闭 channel
	go func() {
		wg.Wait()
		close(results)
	}()

	// 聚合结果
	var firstErr error
	// freshOK 表示有源真正拉取成功；mergedAny 表示有源产出了可入缓存的条目（含缓存回退）。
	// 两者都必须触发前置下发，但 lastUpdate 只记录真正的成功：把回退记成「刚同步过」
	// 会让面板上的同步时间永远新鲜，掩盖外网长期不可达的事实。
	freshOK := false
	mergedAny := false
	for result := range results {
		m.updateSourceStats(result)
		if result.Err != nil {
			// 拉取失败但有本地缓存：条目照常合并并触发前置下发，失败计数与熔断
			// 仍按真实结果记；日志用 WARN 区分，不冒充刷新成功。
			if result.FromCache && len(result.Entries) > 0 {
				mergedAny = true
				m.cache.Merge(result.Entries)
				slog.Warn("情报源拉取失败，改用本地缓存",
					"source", result.Source, "entries", len(result.Entries), "error", result.Err)
			} else {
				slog.Warn("情报源刷新失败", "source", result.Source, "error", result.Err)
			}
			if firstErr == nil {
				firstErr = result.Err
			}
			continue
		}
		freshOK = true
		mergedAny = true
		m.cache.Merge(result.Entries)
		slog.Info("情报源刷新成功", "source", result.Source, "entries", len(result.Entries), "duration", result.Duration)
	}

	if freshOK {
		m.mu.Lock()
		m.lastUpdate = time.Now()
		m.mu.Unlock()
	}
	// 只有缓存回退时也下发：否则外网不可达的机器重启后内核里一条名单都没有。
	if mergedAny {
		m.firePreload()
	}

	return firstErr
}

// SetPreloadHook 注册刷新完成后的名单同步回调。
func (m *FeedManager) SetPreloadHook(fn func([]FeedEntry)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.preloadHook = fn
}

// SetPreloadStatsProvider 注册前置同步读数来源。
func (m *FeedManager) SetPreloadStatsProvider(fn func() PreloadStats) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.preloadStatsFn = fn
}

// PreloadStats 返回前置同步读数；未开启前置时返回零值（Enabled=false）。
func (m *FeedManager) PreloadStats() PreloadStats {
	m.mu.RLock()
	fn := m.preloadStatsFn
	m.mu.RUnlock()
	if fn == nil {
		return PreloadStats{}
	}
	return fn()
}

// Snapshot 返回缓存中当前有效条目的副本，供前置同步器在租约确认后补一次同步。
func (m *FeedManager) Snapshot() []FeedEntry {
	return m.cache.Snapshot()
}

func (m *FeedManager) firePreload() {
	m.mu.RLock()
	hook := m.preloadHook
	m.mu.RUnlock()
	if hook != nil {
		hook(m.cache.Snapshot())
	}
}

// refreshOne 刷新单个源。
func (m *FeedManager) refreshOne(ctx context.Context, src FeedSource) RefreshResult {
	start := time.Now()

	data, err := m.http.Fetch(ctx, src.URL())
	if err != nil {
		if cached, ok := m.refreshFromCache(src, err); ok {
			cached.Duration = time.Since(start)
			return cached
		}
		return RefreshResult{
			Source:   src.Name(),
			Err:      err,
			Duration: time.Since(start),
		}
	}

	entries, err := src.Parse(data)
	if err != nil {
		return RefreshResult{
			Source:   src.Name(),
			Err:      err,
			Duration: time.Since(start),
		}
	}

	// 0 条按失败处理：HTTP 200 却解析不出条目，通常是上游改了格式或返回维护页。
	// 若当成功，则清零连续失败计数、解除熔断并刷新 LastUpdate，面板显示
	// 「同步成功 0 条」而该源实际已失效。
	if len(entries) == 0 {
		return RefreshResult{
			Source:   src.Name(),
			Err:      errors.New("解析结果为空"),
			Duration: time.Since(start),
		}
	}

	if m.disk != nil {
		if err := m.disk.save(src.Name(), data); err != nil {
			slog.Warn("情报源缓存写入失败", "source", src.Name(), "error", err)
		}
	}

	return RefreshResult{
		Source:   src.Name(),
		Entries:  entries,
		Duration: time.Since(start),
	}
}

// refreshFromCache 在拉取失败时用上次成功保存的原文重新解析。
//
// 返回 ok=false 表示没有可用缓存，或缓存也解析不出条目——调用方按原拉取错误上报。
// 命中时仍保留 Err（本次拉取确实失败，失败计数与熔断照常），但带上 Entries 与
// FromCache：聚合层会照常合并这些条目并触发前置下发，否则外网不可达的机器会完全
// 没有名单。数据来自缓存的事实由 WARN 日志与 FromCache 字段区分，不冒充刷新成功。
func (m *FeedManager) refreshFromCache(src FeedSource, fetchErr error) (RefreshResult, bool) {
	if m.disk == nil {
		return RefreshResult{}, false
	}
	data, err := m.disk.load(src.Name())
	if err != nil {
		return RefreshResult{}, false
	}
	entries, err := src.Parse(data)
	if err != nil || len(entries) == 0 {
		return RefreshResult{}, false
	}
	return RefreshResult{
		Source:    src.Name(),
		Entries:   entries,
		FromCache: true,
		Err:       fetchErr,
	}, true
}

// updateSourceStats 更新源统计信息，包含熔断器逻辑。
//
// 成功时：ConsecutiveFailures 归零，清除冷却时间。
// 失败时：ConsecutiveFailures 累加；达到阈值时设置冷却截止时间并记录告警。
func (m *FeedManager) updateSourceStats(result RefreshResult) {
	m.mu.Lock()
	defer m.mu.Unlock()

	stats, ok := m.stats[result.Source]
	if !ok {
		return
	}

	stats.RefreshCount++
	if result.Err != nil {
		stats.Error = result.Err
		stats.ErrorCount++
		stats.ConsecutiveFailures++
		// 缓存回退的条目确实在生效，读数必须按生效条数记：否则面板显示
		// entry_count=0 + error，运维会以为名单空了，实际仍在拦。LastUpdate
		// 不跟着刷新——回退不冒充「刚刚拉取成功」。
		if result.FromCache {
			stats.EntryCount = len(result.Entries)
		} else {
			stats.EntryCount = 0
		}

		// 达到熔断阈值：设置冷却截止时间
		if stats.ConsecutiveFailures >= m.cfg.FailureThreshold && stats.CircuitBrokenUntil.IsZero() {
			stats.CircuitBrokenUntil = time.Now().Add(m.cfg.CooldownDuration)
			slog.Warn("情报源连续失败达到阈值，进入熔断冷却期",
				"source", result.Source,
				"consecutive_failures", stats.ConsecutiveFailures,
				"cooldown_until", stats.CircuitBrokenUntil,
				"cooldown_duration", m.cfg.CooldownDuration)
		}
	} else {
		stats.Error = nil
		stats.LastUpdate = time.Now()
		stats.EntryCount = len(result.Entries)
		// 成功：连续失败计数归零，清除冷却时间
		stats.ConsecutiveFailures = 0
		stats.CircuitBrokenUntil = time.Time{}
	}
}

// Lookup 查询 IP 是否在情报缓存中。
// enabled 报告运行期总开关状态：LiveEnabled 优先，缺省回落到构造期 Enabled。
func (m *FeedManager) enabled() bool {
	if m.cfg.LiveEnabled != nil {
		return m.cfg.LiveEnabled()
	}
	return m.cfg.Enabled
}

// Enabled 报告运行期总开关状态（供 HTTP 手动同步等同步路径使用）。
func (m *FeedManager) Enabled() bool { return m.enabled() }

// Lookup 查询 IP 是否命中情报缓存；总开关关闭时一律不命中。
//
// 缓存本身不清理（重新打开后无需重新拉取即可恢复），但判定层不能拿关闭期间的
// 旧情报直封——开关的语义是「不查询、不命中」。
func (m *FeedManager) Lookup(ip netip.Addr) (*FeedEntry, bool) {
	if !m.enabled() {
		return nil, false
	}
	return m.cache.Lookup(ip)
}

// StartScheduler 启动定时调度器。
func (m *FeedManager) StartScheduler() {
	m.scheduler.Start(m.ctx, func() {
		if !m.enabled() {
			// 关闭期间只做过期清理，不发任何网络请求。
			m.cache.Cleanup()
			return
		}
		if err := m.RefreshAll(m.ctx); err != nil {
			slog.Warn("定时刷新情报失败", "error", err)
		}
		// 每次刷新后清理过期缓存条目，防止源停止刷新时条目持续累积
		m.cache.Cleanup()
	})
}

// Stop 停止调度器并清理资源。返回后不再有调度 goroutine 在跑。
//
// 顺序是先取消、再等待，两项都不能换：
//   - 先 m.cancel()：在跑的 RefreshAll 用的是同一个 m.ctx（StartScheduler 传进 fn，
//     http.go 的 fetchOnce 用它构造请求），取消会立刻中断 in-flight 请求和重试退避，
//     Stop 不必等满一整轮网络拉取。反过来先等 Run 就只能在整轮拉取结束后才返回。
//   - 再 scheduler.Stop()：它关闭停止信号并等 Run 退出，Run 只在当前这轮 fn
//     （RefreshAll + 缓存清理）返回后才检查停止信号，因此 Stop 返回时刷新确实收尾，
//     不会出现「管理器已停但仍在写缓存」的关停顺序错误，也不泄漏 goroutine。
//
// 等待上界：若 fn 不响应取消，Stop 仍会等它跑完；HTTP 客户端自带超时
// （Config.HTTPTimeout 默认 30s，见 DefaultConfig），单轮最长约
// (MaxRetries+1)*HTTPTimeout，不是无界等待。
// 重复调用安全：cancel 与 scheduler.Stop 都是幂等的。
func (m *FeedManager) Stop() {
	m.cancel()
	m.scheduler.Stop()
}

// Stats 返回所有源的统计信息。
func (m *FeedManager) Stats() []SourceStats {
	m.mu.RLock()
	defer m.mu.RUnlock()

	result := make([]SourceStats, 0, len(m.stats))
	for _, s := range m.stats {
		result = append(result, *s)
	}
	return result
}

// SourceConfigs 返回配置的源列表副本（API 读侧用来补 URL/分类/置信度等静态字段）。
func (m *FeedManager) SourceConfigs() []SourceConfig {
	out := make([]SourceConfig, len(m.cfg.Sources))
	copy(out, m.cfg.Sources)
	return out
}

// BackgroundContext 返回管理器的生命周期上下文：Stop 时被取消。
// 手动触发的后台刷新挂在它上面，进程关停时刷新随之收敛，而不是绑在某个请求上。
func (m *FeedManager) BackgroundContext() context.Context {
	return m.ctx
}

// CacheStats 返回缓存统计信息。
func (m *FeedManager) CacheStats() CacheStats {
	return m.cache.Stats()
}

// LastUpdate 返回上次成功更新时间。
func (m *FeedManager) LastUpdate() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.lastUpdate
}

// SourceCount 返回启用的源数量。
func (m *FeedManager) SourceCount() int {
	return len(m.sources)
}
