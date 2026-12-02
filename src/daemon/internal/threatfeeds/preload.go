package threatfeeds

import (
	"log/slog"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/bans"
	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/contract"
	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/threatfeeds/sources"
)

// 前置名单的默认预算。
//
// 内核封禁表默认容量 65535 条（fw_max_ban_entries），且到限即拒绝新增。名单条目
// 与真实封禁共用这张表，所以前置必须留出余量：默认 2 万条，剩余容量留给攻击判定。
// 调大之前先确认 fw_max_ban_entries，否则表满时真实封禁会被静默拒绝（内核只递增
// ban_table_full_rejects 计数）。
const (
	DefaultPreloadMaxEntries = 20000
	DefaultPreloadRatePerSec = 100
)

// PreloadConfig 是「情报名单前置拦截」的配置。
//
// 与 threat_feeds.enabled 的关系：总开关关闭时前置同步也不跑；这里是它的子开关，
// 默认关闭——名单直接进内核封禁表会改变现网的封禁行为，须显式开启。
type PreloadConfig struct {
	// Enabled 控制是否把情报名单下发到内核封禁表。
	Enabled bool
	// MaxEntries 是常驻内核的名单条目上限，默认 20000。
	MaxEntries int
	// MinConfidence 是允许下发的置信度下限，默认取判定层的直封阈值 0.8。
	MinConfidence float64
	// Sources 是允许下发的源名；为空表示所有已启用的源。
	Sources []string
	// DurationSecs 是下发条目的时长；0 表示永久（名单移除时由同步器撤销）。
	DurationSecs uint32
	// RatePerSec 是每秒下发条数，默认 100。内核只对非名单条目扣泛洪闸门，
	// "intel:" 条目不受 200 条/秒限制；全量重建时可调大到 20 万。
	RatePerSec int
}

// PreloadStats 是前置同步的可观测读数。
type PreloadStats struct {
	Enabled    bool
	Applied    int
	Pending    int
	Target     int
	MaxEntries int
	Added      uint64
	Removed    uint64
	Failed     uint64
	Skipped    int
}

// BanSyncer 是前置同步依赖的内核封禁通道，由 *kernel.Client 经适配器满足。
type BanSyncer interface {
	Ban(addr netip.Addr, prefixLen uint8, durationSecs uint32, reason string) error
	Unban(addr netip.Addr, prefixLen uint8) error
}

// preloadTarget 是一条已下发的名单条目。保存 addr/prefix 而不是键字符串，撤销时
// 不必再解析键。
type preloadTarget struct {
	addr   netip.Addr
	prefix uint8
	reason string
}

type preloadOp struct {
	ban    bool
	key    string
	target preloadTarget
}

// Preloader 把情报缓存中的名单同步到内核封禁表。
//
// 流程：刷新完成 → 快照 → 按置信度/源/前缀过滤 → 网段优先排序并截断到预算 →
// 与已下发集合求差 → 单 worker 限速下发。内核查找侧仍是既有的一趟分层哈希，命中
// 即返回；这里只决定「名单里有哪些条目常驻」。
type Preloader struct {
	cfg    PreloadConfig
	sink   BanSyncer
	logger *slog.Logger

	ops       chan preloadOp
	stop      chan struct{}
	wg        sync.WaitGroup
	closeOnce sync.Once

	mu      sync.Mutex
	closed  bool
	applied map[string]preloadTarget
	pending int
	target  int
	skipped int
	added   uint64
	removed uint64
	failed  uint64
}

// NewPreloader 创建并启动前置同步器。sink 为 nil 时只统计不下发。
func NewPreloader(cfg PreloadConfig, sink BanSyncer, logger *slog.Logger) *Preloader {
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = DefaultPreloadMaxEntries
	}
	if cfg.MinConfidence <= 0 {
		cfg.MinConfidence = 0.8
	}
	if cfg.RatePerSec <= 0 {
		cfg.RatePerSec = DefaultPreloadRatePerSec
	}
	if logger == nil {
		logger = slog.Default()
	}
	p := &Preloader{
		cfg:     cfg,
		sink:    sink,
		logger:  logger,
		ops:     make(chan preloadOp, cfg.MaxEntries*2+1024),
		stop:    make(chan struct{}),
		applied: make(map[string]preloadTarget),
	}
	p.wg.Add(1)
	go p.run()
	return p
}

// Sync 用一份完整快照替换前置名单。
//
// 必须是全量快照：增删都按「目标集 vs 已下发集」求差，增量输入会把未出现的条目
// 误判为需要撤销。
func (p *Preloader) Sync(entries []FeedEntry) {
	if p == nil || p.sink == nil || !p.cfg.Enabled {
		return
	}

	var sourceFilter map[string]bool
	if len(p.cfg.Sources) > 0 {
		sourceFilter = make(map[string]bool, len(p.cfg.Sources))
		for _, s := range p.cfg.Sources {
			sourceFilter[s] = true
		}
	}

	candidates := make([]FeedEntry, 0, len(entries))
	for _, e := range entries {
		if e.Confidence < p.cfg.MinConfidence {
			continue
		}
		if sourceFilter != nil && !sourceFilter[e.Source] {
			continue
		}
		// 与缓存入口同一条前缀下限：0.0.0.0/0 这类过宽网段绝不能进内核。
		if !sources.IsUsablePrefix(e.IP) {
			continue
		}
		candidates = append(candidates, e)
	}

	// 排序必须确定：同等条件下每次刷新选出的子集一致，否则预算截断会让条目
	// 在刷新之间来回抖动（反复封禁/解封）。预算有限时先按质量取胜：置信度高
	// 的条目先入选（IPsum 的置信度由 COUNT 派生），再在同置信度内偏好网段。
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.Confidence != b.Confidence {
			return a.Confidence > b.Confidence
		}
		aFull, bFull := a.IP.Addr().BitLen(), b.IP.Addr().BitLen()
		aCIDR, bCIDR := a.IP.Bits() != aFull, b.IP.Bits() != bFull
		if aCIDR != bCIDR {
			return aCIDR // 同置信度下网段优先：一条覆盖多地址，预算效率更高
		}
		if a.IP.Bits() != b.IP.Bits() {
			return a.IP.Bits() < b.IP.Bits() // 覆盖更大的优先
		}
		return a.IP.String() < b.IP.String()
	})

	target := make(map[string]preloadTarget, len(candidates))
	for _, e := range candidates {
		if len(target) >= p.cfg.MaxEntries {
			break
		}
		pfx := preloadPrefix(e.IP)
		key := pfx.String()
		if _, ok := target[key]; ok {
			continue
		}
		target[key] = preloadTarget{
			addr:   pfx.Addr(),
			prefix: uint8(pfx.Bits()),
			reason: preloadReason(e.Source),
		}
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	ops := make([]preloadOp, 0, len(target))
	for key, tgt := range target {
		if _, ok := p.applied[key]; !ok {
			ops = append(ops, preloadOp{ban: true, key: key, target: tgt})
		}
	}
	for key, tgt := range p.applied {
		if _, ok := target[key]; !ok {
			ops = append(ops, preloadOp{ban: false, key: key, target: tgt})
		}
	}
	p.pending += len(ops)
	p.target = len(target)
	p.skipped = len(candidates) - len(target)
	applied := len(p.applied)
	skipped := p.skipped
	p.mu.Unlock()

	queued := 0
	for _, op := range ops {
		select {
		case p.ops <- op:
			queued++
		case <-p.stop:
			// 关闭中：剩余条目不处理，下次启动的 prune + Snapshot 会重建名单。
			p.mu.Lock()
			p.pending -= len(ops) - queued
			p.mu.Unlock()
			return
		default:
			// 队列满只可能发生在上一轮仍在排空时；丢掉本轮差额，下次刷新会重算。
			p.mu.Lock()
			p.pending--
			p.mu.Unlock()
			p.logger.Warn("前置名单队列已满，本轮部分条目延后", "key", op.key)
		}
	}

	if queued > 0 {
		p.logger.Info("前置名单已同步",
			"target", len(target), "applied", applied, "queued", queued,
			"skipped", skipped, "max_entries", p.cfg.MaxEntries)
	}
}

// Stats 返回当前读数。
func (p *Preloader) Stats() PreloadStats {
	if p == nil {
		return PreloadStats{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return PreloadStats{
		Enabled:    p.cfg.Enabled,
		Applied:    len(p.applied),
		Pending:    p.pending,
		Target:     p.target,
		MaxEntries: p.cfg.MaxEntries,
		Added:      p.added,
		Removed:    p.removed,
		Failed:     p.failed,
		Skipped:    p.skipped,
	}
}

// Close 停止同步器。revoke 为 true 时撤销内核里由本同步器下发的条目。
//
// 撤销逐条下发：内核解封不受泛洪闸门限制，几万条也在毫秒到秒级完成，不会拖住
// systemd 停止超时。
func (p *Preloader) Close(revoke bool) {
	if p == nil {
		return
	}
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.closed = true
		p.mu.Unlock()
		close(p.stop)
		p.wg.Wait()

		if !revoke || p.sink == nil {
			return
		}
		p.mu.Lock()
		targets := make([]preloadTarget, 0, len(p.applied))
		for _, t := range p.applied {
			targets = append(targets, t)
		}
		p.mu.Unlock()
		for _, t := range targets {
			if err := p.sink.Unban(t.addr, t.prefix); err != nil {
				p.logger.Warn("前置名单撤销失败",
					"addr", t.addr.String(), "prefix", t.prefix, "error", err)
			}
		}
		p.logger.Info("前置名单已撤销", "entries", len(targets))
	})
}

func (p *Preloader) run() {
	defer p.wg.Done()
	interval := time.Second / time.Duration(p.cfg.RatePerSec)
	first := true
	for {
		var op preloadOp
		select {
		case <-p.stop:
			return
		case op = <-p.ops:
		}
		if !first {
			time.Sleep(interval)
		}
		first = false

		var err error
		if op.ban {
			err = p.sink.Ban(op.target.addr, op.target.prefix, p.cfg.DurationSecs, op.target.reason)
		} else {
			err = p.sink.Unban(op.target.addr, op.target.prefix)
		}

		p.mu.Lock()
		if err == nil {
			if op.ban {
				p.applied[op.key] = op.target
				p.added++
			} else {
				delete(p.applied, op.key)
				p.removed++
			}
		} else {
			p.failed++
		}
		p.pending--
		p.mu.Unlock()

		if err != nil {
			p.logger.Warn("前置名单下发失败", "key", op.key, "ban", op.ban, "error", err)
		}
	}
}

// preloadPrefix 把 IPv4 映射地址（::ffff:a.b.c.d/128）折叠回 IPv4 前缀。
//
// 不折叠的话，一条 v4-mapped 条目会以内核 AF_INET6 下发，而钩子对 IPv4 报文
// 查的是 AF_INET 表，这条永远不命中；快照与 Lookup 的归一化口径也会分叉。
func preloadPrefix(p netip.Prefix) netip.Prefix {
	addr := p.Addr()
	if !addr.Is4In6() {
		return p.Masked()
	}
	addr = addr.Unmap()
	bits := p.Bits() - 96
	if bits < 0 {
		bits = 0
	}
	if bits > addr.BitLen() {
		bits = addr.BitLen()
	}
	return netip.PrefixFrom(addr, bits).Masked()
}

// preloadReason 生成带来源标签的封禁原因。前缀必须等于 bans.IntelReasonPrefix，
// 事件泵据此把这类条目挡在镜像与底账之外。
func preloadReason(source string) string {
	r := bans.IntelReasonPrefix + source
	if len(r) > contract.FixedReasonLen {
		r = r[:contract.FixedReasonLen]
	}
	return r
}
