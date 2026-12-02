package threatfeeds

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/bans"
)

type sinkCall struct {
	addr   netip.Addr
	prefix uint8
	reason string
}

type fakeSink struct {
	mu     sync.Mutex
	bans   []sinkCall
	unbans []sinkCall
}

func (f *fakeSink) Ban(addr netip.Addr, prefixLen uint8, _ uint32, reason string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.bans = append(f.bans, sinkCall{addr: addr, prefix: prefixLen, reason: reason})
	return nil
}

func (f *fakeSink) Unban(addr netip.Addr, prefixLen uint8) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unbans = append(f.unbans, sinkCall{addr: addr, prefix: prefixLen})
	return nil
}

func (f *fakeSink) snapshot() ([]sinkCall, []sinkCall) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sinkCall(nil), f.bans...), append([]sinkCall(nil), f.unbans...)
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met before deadline")
}

func entry(cidr, source string, confidence float64) FeedEntry {
	return FeedEntry{
		IP:         netip.MustParsePrefix(cidr),
		Source:     source,
		Confidence: confidence,
		ExpiresAt:  time.Now().Add(time.Hour),
	}
}

func newTestPreloader(t *testing.T, sink BanSyncer, cfg PreloadConfig) *Preloader {
	t.Helper()
	cfg.Enabled = true
	cfg.RatePerSec = 10000
	if cfg.MaxEntries == 0 {
		cfg.MaxEntries = 100
	}
	p := NewPreloader(cfg, sink, nil)
	t.Cleanup(func() { p.Close(false) })
	return p
}

// 低置信度、未授权源与不可用前缀都不应下发。
func TestPreloaderFilters(t *testing.T) {
	sink := &fakeSink{}
	p := newTestPreloader(t, sink, PreloadConfig{
		MinConfidence: 0.8,
		Sources:       []string{"ipsum"},
	})

	p.Sync([]FeedEntry{
		entry("1.0.0.0/8", "ipsum", 0.8),
		entry("2.0.0.0/8", "ipsum", 0.79),          // 低于阈值
		entry("3.0.0.0/8", "firehol_level1", 0.85), // 源不在白名单
		entry("0.0.0.0/0", "ipsum", 0.9),           // 过宽前缀
	})

	waitFor(t, func() bool {
		bansCalls, _ := sink.snapshot()
		return len(bansCalls) == 1
	})
	bansCalls, _ := sink.snapshot()
	if got := bansCalls[0].addr.String(); got != "1.0.0.0" || bansCalls[0].prefix != 8 {
		t.Fatalf("unexpected ban target: %+v", bansCalls[0])
	}
	if stats := p.Stats(); stats.Skipped != 0 {
		t.Fatalf("skipped should count only budget overflow, got %d", stats.Skipped)
	}
}

// 预算截断按置信度取舍：高置信度的单机条目挤掉低置信度的网段。
func TestPreloaderPrefersConfidence(t *testing.T) {
	sink := &fakeSink{}
	p := newTestPreloader(t, sink, PreloadConfig{
		MinConfidence: 0.8,
		MaxEntries:    2,
	})

	p.Sync([]FeedEntry{
		entry("9.9.9.9/32", "ipsum", 0.99),
		entry("4.4.4.4/32", "ipsum", 0.98),
		entry("12.0.0.0/8", "ipsum", 0.81),
		entry("13.0.0.0/12", "ipsum", 0.80),
	})

	waitFor(t, func() bool {
		bansCalls, _ := sink.snapshot()
		return len(bansCalls) == 2
	})
	bansCalls, _ := sink.snapshot()
	for _, c := range bansCalls {
		if c.prefix != 32 {
			t.Fatalf("higher-confidence hosts should win the budget, got %+v", bansCalls)
		}
	}
	if stats := p.Stats(); stats.Skipped != 2 {
		t.Fatalf("expected 2 skipped entries, got %d", stats.Skipped)
	}
}

// 置信度相同时网段优先，且截断是确定性的。
func TestPreloaderPrefersCIDRAtSameConfidence(t *testing.T) {
	sink := &fakeSink{}
	p := newTestPreloader(t, sink, PreloadConfig{
		MinConfidence: 0.8,
		MaxEntries:    2,
	})

	p.Sync([]FeedEntry{
		entry("9.9.9.9/32", "ipsum", 0.9),
		entry("4.4.4.4/32", "ipsum", 0.9),
		entry("12.0.0.0/8", "ipsum", 0.9),
		entry("13.0.0.0/12", "ipsum", 0.9),
	})

	waitFor(t, func() bool {
		bansCalls, _ := sink.snapshot()
		return len(bansCalls) == 2
	})
	bansCalls, _ := sink.snapshot()
	for _, c := range bansCalls {
		if c.prefix == 32 {
			t.Fatalf("CIDR entries should win at equal confidence, got %+v", bansCalls)
		}
	}
}

// 第二次同步只处理差集：集合不变不发指令，移除的条目要撤销。
func TestPreloaderDiff(t *testing.T) {
	sink := &fakeSink{}
	p := newTestPreloader(t, sink, PreloadConfig{MinConfidence: 0.8})

	first := []FeedEntry{entry("5.0.0.0/8", "ipsum", 0.9), entry("6.0.0.0/8", "ipsum", 0.9)}
	p.Sync(first)
	waitFor(t, func() bool {
		bansCalls, _ := sink.snapshot()
		return len(bansCalls) == 2
	})

	p.Sync(first)
	time.Sleep(50 * time.Millisecond)
	if bansCalls, _ := sink.snapshot(); len(bansCalls) != 2 {
		t.Fatalf("unchanged snapshot must not resend, got %d bans", len(bansCalls))
	}

	p.Sync([]FeedEntry{entry("5.0.0.0/8", "ipsum", 0.9)})
	waitFor(t, func() bool {
		_, unbans := sink.snapshot()
		return len(unbans) == 1
	})
	_, unbans := sink.snapshot()
	if got := unbans[0].addr.String(); got != "6.0.0.0" || unbans[0].prefix != 8 {
		t.Fatalf("unexpected unban target: %+v", unbans[0])
	}
}

// 超过队列缓冲上限的一批条目必须一条不少：队列满时 Sync 阻塞等待 worker，
// 而不是像旧实现那样静默丢弃本轮差额。
func TestPreloaderLargeBatchQueuesAll(t *testing.T) {
	sink := &fakeSink{}
	p := newTestPreloader(t, sink, PreloadConfig{
		MinConfidence: 0.8,
		MaxEntries:    4000,
	})

	const total = 3000 // 远大于 maxQueuedOps，必然触发背压
	entries := make([]FeedEntry, 0, total)
	for i := 0; i < total; i++ {
		// 用公网段：私网与保留网段会被 IsUsablePrefix 挡在名单之外，测不到队列。
		entries = append(entries, entry(fmt.Sprintf("11.%d.%d.0/24", i/256, i%256), "ipsum", 0.9))
	}
	p.Sync(entries)

	waitFor(t, func() bool {
		stats := p.Stats()
		return stats.Applied == total && stats.Pending == 0
	})
	if bansCalls, _ := sink.snapshot(); len(bansCalls) != total {
		t.Fatalf("下发 %d 条，期望 %d（队列满时不得丢条目）", len(bansCalls), total)
	}
}

// reason 必须带上事件泵识别的 intel 前缀。
func TestPreloaderReasonPrefix(t *testing.T) {
	if got := preloadReason("ipsum"); got != bans.IntelReasonPrefix+"ipsum" {
		t.Fatalf("reason %q does not start with %q", got, bans.IntelReasonPrefix)
	}
	if got := preloadReason("a-very-long-source-name-beyond-the-wire-field"); len(got) > 32 {
		t.Fatalf("reason exceeds wire field: %d bytes", len(got))
	}
}

// Close(true) 撤销已下发的条目，Close(false) 保留。
func TestPreloaderCloseRevoke(t *testing.T) {
	sink := &fakeSink{}
	p := newTestPreloader(t, sink, PreloadConfig{MinConfidence: 0.8})
	p.Sync([]FeedEntry{entry("7.0.0.0/8", "ipsum", 0.9)})
	waitFor(t, func() bool {
		bansCalls, _ := sink.snapshot()
		return len(bansCalls) == 1
	})

	p.Close(true)
	_, unbans := sink.snapshot()
	if len(unbans) != 1 {
		t.Fatalf("expected revoked entry, got %d unbans", len(unbans))
	}
}

// v4-mapped 前缀必须折叠回 IPv4，否则会以 AF_INET6 下发而 IPv4 报文永不命中。
func TestPreloadPrefixUnmapsV4In6(t *testing.T) {
	cases := []struct {
		in   string
		addr string
		bits int
	}{
		{"::ffff:1.2.3.4/128", "1.2.3.4", 32},
		{"::ffff:1.2.3.0/120", "1.2.3.0", 24},
		{"1.2.3.4/32", "1.2.3.4", 32},
		{"2001:db8::/32", "2001:db8::", 32},
	}
	for _, c := range cases {
		got := preloadPrefix(netip.MustParsePrefix(c.in))
		if got.Addr().String() != c.addr || got.Bits() != c.bits {
			t.Fatalf("preloadPrefix(%s) = %s, want %s/%d", c.in, got, c.addr, c.bits)
		}
		if got.Addr().Is4In6() {
			t.Fatalf("preloadPrefix(%s) still v4-mapped: %s", c.in, got)
		}
	}
}
