package threatfeeds

import (
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/threatfeeds/sources"
)

// MaxCacheEntries 是缓存条目上限，防止恶意/错误配置的源导致内存耗尽。
// 100 万条约 100-200 MB，覆盖已知大型情报源（如 IPsum 聚合多源）。
// 与解析期上限共用同一常量：解析先截断，缓存再做第二道防线，两处不得分叉。
const MaxCacheEntries = sources.MaxEntriesPerSource

// FeedCache 是情报缓存，支持并发安全的读写。
//
// 设计目标：
//   - 原子更新：Merge 时构建新 map，避免长时间持有写锁
//   - 精确匹配 + CIDR 匹配：精确条目按地址直查；网段按前缀长度分桶，
//     查询时只对「实际出现过的长度」各做一次 map 查找，不遍历全部条目
//   - 过期清理：Lookup 时跳过已过期条目
type FeedCache struct {
	// mergeMu 串行化 Merge / Cleanup / Clear：三者都基于「读旧表 → 锁外构建 → 换指针」
	// 的模式，如果允许交错，一次并发 Cleanup 删掉的过期条目会被另一方的旧快照写回。
	// 它不保护读路径，Lookup 仍然只取 mu 的读锁。
	mergeMu sync.Mutex

	mu      sync.RWMutex
	entries map[string]*FeedEntry // key: 全长条目用地址，网段条目用掩码后的 prefix
	// cidr 按前缀长度分桶，桶键是掩码后的网段字符串。分桶的原因：判定层每行日志都
	// 查一次缓存，网段条目有数千条，逐条 Contains 会让热路径变成 O(条目数)。
	cidr     map[uint8]map[string]*FeedEntry
	cidrLens []uint8
	stats    CacheStats
	// 命中/未命中计数器用 atomic，避免在读锁下修改 stats 导致数据竞争
	exactHits atomic.Uint64
	cidrHits  atomic.Uint64
	misses    atomic.Uint64
}

// CacheStats 是缓存统计信息。
type CacheStats struct {
	// TotalEntries 是总条目数（包括已过期）。
	TotalEntries int
	// ActiveEntries 是有效条目数（未过期）。
	ActiveEntries int
	// ExactHits 是精确匹配命中次数。
	ExactHits uint64
	// CIDRHits 是 CIDR 匹配命中次数。
	CIDRHits uint64
	// Misses 是未命中次数。
	Misses uint64
	// LastUpdate 是上次更新时间。
	LastUpdate time.Time
}

// NewFeedCache 创建新的缓存。
func NewFeedCache() *FeedCache {
	c := &FeedCache{
		entries: make(map[string]*FeedEntry),
		cidr:    make(map[uint8]map[string]*FeedEntry),
	}
	return c
}

// canonicalPrefix 把 IPv4-mapped IPv6 前缀归一成 IPv4 前缀，其余原样返回。
//
// 情报源偶尔用 `::ffff:a.b.c.d` 写 IPv4。Lookup 会把查询地址 Unmap 成 IPv4，
// 若不在这里归一，这类条目的键是 v6 形态、前缀桶长度是 120 以上，永远不会命中。
func canonicalPrefix(p netip.Prefix) netip.Prefix {
	if !p.IsValid() {
		return netip.Prefix{}
	}
	p = p.Masked()
	addr := p.Addr()
	if !addr.Is4In6() {
		return p
	}
	bits := p.Bits() - 96
	if bits < 0 {
		// 映射前缀短于 /96，归约不出任何 IPv4 网段。绝不能钳成 /0：那样一条
		// ::ffff:0.0.0.0/96 就会变成 0.0.0.0/0 并命中任意 IPv4。
		return netip.Prefix{}
	}
	return netip.PrefixFrom(addr.Unmap(), bits)
}

// entryKey 返回条目在缓存里的规范键：全长条目用裸地址，网段用掩码后的 prefix。
//
// 全长条目必须落到裸地址键上，否则 Lookup 的 `ip.String()` 永远对不上
// `prefix.String()`（带 `/32`），精确快路径会退化成全表遍历。
func entryKey(p netip.Prefix) (key string, isCIDR bool, bits uint8) {
	p = canonicalPrefix(p)
	addr := p.Addr()
	if (addr.Is4() && p.Bits() == 32) || (addr.Is6() && p.Bits() == 128) {
		return addr.String(), false, 0
	}
	return p.String(), true, uint8(p.Bits())
}

// Merge 合并新条目到缓存。
//
// 键冲突时保留 confidence 更高的条目；相等时保留先到的条目。
//
// 锁的范围：旧条目快照只在读锁内取一次，合并与索引构建全部在锁外完成，写锁只用来
// 替换指针。判定层每一行日志都要 Lookup，大源刷新（百万条）若全程持写锁，这些查询
// 会排在整轮合并之后——这正是「刷新期间判定被拖慢」的来源。并发 Merge 由 mergeMu
// 串行化，因此「读快照 → 合并 → 换指针」之间不会丢失另一次合并的结果。
func (c *FeedCache) Merge(newEntries []FeedEntry) {
	if len(newEntries) == 0 {
		return
	}

	c.mergeMu.Lock()
	defer c.mergeMu.Unlock()

	now := time.Now()
	// 读锁内只复制指针（FeedEntry 构造后不再改写），不阻塞并发的 Lookup。
	c.mu.RLock()
	merged := make(map[string]*FeedEntry, len(c.entries)+len(newEntries))
	for k, v := range c.entries {
		if now.Before(v.ExpiresAt) {
			merged[k] = v
		}
	}
	c.mu.RUnlock()

	// 添加新条目（受上限保护）。
	//
	// 同一 IP 常被多个源重复收录（IPsum/FireHOL/DShield 大量重叠），而各源并发刷新、
	// 结果到达顺序不确定。若按键直接覆盖，最终置信度取决于 goroutine 谁先跑完；
	// 因此冲突时只让更高置信度的条目胜出，相等则保留先到的，保证结果与顺序无关。
	for i := range newEntries {
		e := &newEntries[i]
		// 缓存入口是第二道防线：绕过源适配器直接 Merge 的未指定/过宽网段
		// （尤其 ::ffff:0.0.0.0/96 归一后是 0.0.0.0/0）一律不入索引。
		if !sources.IsUsablePrefix(e.IP) {
			continue
		}
		key, _, _ := entryKey(e.IP)
		if existing, ok := merged[key]; ok {
			if e.Confidence > existing.Confidence {
				merged[key] = e
			}
			continue
		}
		if len(merged) >= MaxCacheEntries {
			break
		}
		merged[key] = e
	}

	// CIDR 索引按合并后的整表重建，而不是只增量并新桶：旧桶里被更高置信度替换的
	// 条目、以及本次合并丢弃的过期条目，都必须从索引里消失，否则 Lookup 会命中
	// 一条已不在 entries 里的旧指针。
	cidr := make(map[uint8]map[string]*FeedEntry)
	active := 0
	for key, e := range merged {
		if now.Before(e.ExpiresAt) {
			active++
		}
		if _, isCIDR, bits := entryKey(e.IP); isCIDR {
			if cidr[bits] == nil {
				cidr[bits] = make(map[string]*FeedEntry)
			}
			cidr[bits][key] = e
		}
	}
	lens := make([]uint8, 0, len(cidr))
	for bits := range cidr {
		lens = append(lens, bits)
	}
	sort.Slice(lens, func(i, j int) bool { return lens[i] < lens[j] })

	// 写锁内只做指针替换，耗时与条目数无关。
	c.mu.Lock()
	c.entries = merged
	c.cidr = cidr
	c.cidrLens = lens
	c.stats.TotalEntries = len(merged)
	c.stats.ActiveEntries = active
	c.stats.LastUpdate = time.Now()
	c.mu.Unlock()
}

// Snapshot 返回当前有效条目的值副本，供前置拦截同步使用。
//
// 复制值而不是指针：调用方会把条目排进内核下发队列并长期持有，不能与 Merge 的
// 「换指针」竞争。已过期条目不在快照内。
func (c *FeedCache) Snapshot() []FeedEntry {
	c.mu.RLock()
	defer c.mu.RUnlock()

	now := time.Now()
	out := make([]FeedEntry, 0, len(c.entries))
	for _, e := range c.entries {
		if e == nil || !now.Before(e.ExpiresAt) {
			continue
		}
		out = append(out, *e)
	}
	return out
}

// Lookup 查询 IP 是否在缓存中。
//
// 先查精确索引，再按出现过的前缀长度逐桶查网段（桶数即前缀种类数，通常个位数）。
// 跳过已过期条目。
func (c *FeedCache) Lookup(ip netip.Addr) (*FeedEntry, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	now := time.Now()
	ip = ip.Unmap()

	// 精确匹配
	if e, ok := c.entries[ip.String()]; ok {
		if now.Before(e.ExpiresAt) {
			c.exactHits.Add(1)
			return e, true
		}
	}

	// CIDR 匹配：按前缀长度分桶，每桶一次 map 查找
	for _, bits := range c.cidrLens {
		p := netip.PrefixFrom(ip, int(bits))
		if !p.IsValid() {
			// 前缀长度超出该地址族（v4 地址遇到 >32 的桶）时跳过。
			continue
		}
		if e, ok := c.cidr[bits][p.Masked().String()]; ok {
			if now.Before(e.ExpiresAt) {
				c.cidrHits.Add(1)
				return e, true
			}
		}
	}

	c.misses.Add(1)
	return nil, false
}

// Stats 返回缓存统计信息。
func (c *FeedCache) Stats() CacheStats {
	now := time.Now()
	c.mu.RLock()
	active := 0
	for _, e := range c.entries {
		if now.Before(e.ExpiresAt) {
			active++
		}
	}
	stats := c.stats
	c.mu.RUnlock()
	stats.ActiveEntries = active
	// 从 atomic 计数器读取，避免与 Lookup 的数据竞争
	stats.ExactHits = c.exactHits.Load()
	stats.CIDRHits = c.cidrHits.Load()
	stats.Misses = c.misses.Load()
	return stats
}

// Clear 清空缓存。
func (c *FeedCache) Clear() {
	c.mergeMu.Lock()
	defer c.mergeMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = make(map[string]*FeedEntry)
	c.cidr = make(map[uint8]map[string]*FeedEntry)
	c.cidrLens = nil
	c.stats = CacheStats{}
	c.exactHits.Store(0)
	c.cidrHits.Store(0)
	c.misses.Store(0)
}

// Cleanup 清理已过期条目。
//
// 与 Merge 共用 mergeMu：否则一次并发 Merge 从旧快照重建出的 entries 会把这里刚删掉的
// 过期条目写回来。删除按条目键同步从 CIDR 桶里摘除，只重建前缀长度列表，不做全量
// rebuildIndexLocked（那是又一次 O(n)）。
func (c *FeedCache) Cleanup() {
	c.mergeMu.Lock()
	defer c.mergeMu.Unlock()

	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	active := 0
	for k, e := range c.entries {
		if !now.Before(e.ExpiresAt) {
			delete(c.entries, k)
			if _, isCIDR, bits := entryKey(e.IP); isCIDR {
				if bucket := c.cidr[bits]; bucket != nil {
					delete(bucket, k)
					if len(bucket) == 0 {
						delete(c.cidr, bits)
					}
				}
			}
		}
	}
	for _, e := range c.entries {
		if now.Before(e.ExpiresAt) {
			active++
		}
	}
	lens := c.cidrLens[:0]
	for bits := range c.cidr {
		lens = append(lens, bits)
	}
	sort.Slice(lens, func(i, j int) bool { return lens[i] < lens[j] })
	c.cidrLens = lens
	c.stats.TotalEntries = len(c.entries)
	c.stats.ActiveEntries = active
}

// Size 返回缓存总条目数（包括已过期）。
func (c *FeedCache) Size() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}
